//go:build integration

package lukk

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stsepelin/lukk-go/models"
)

type brokenOTP struct{ err error }

func (p brokenOTP) Generate(string, string) (string, string, error)  { return "", "", p.err }
func (p brokenOTP) Validate(string, string, time.Time) (bool, error) { return false, p.err }

type lockAfterRead struct{ DatabaseLockouts }

func (lockAfterRead) Lock(_ context.Context, _ LockoutSubject, now int64) (models.Lockout, error) {
	return models.Lockout{Locked: &now}, nil
}

func TestFactorProviderFailureAndIdentityChanges(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	if _, _, err := (TOTPProvider{}).Generate("", ""); err == nil {
		t.Fatal("missing issuer accepted")
	}
	f := setup(t, func(c *Config) { c.TwoFactor = true; c.LockoutAttempts = 1 })
	f.register(t)
	for _, failure := range []error{errInjectedIO, nil} {
		f.cfg.OTP = brokenOTP{failure}
		if result, err := f.EnableTwoFactor(ctx, "1"); err == nil || result.URI != "" || failure != nil && !errors.Is(err, failure) {
			t.Fatal("invalid provider accepted", err)
		}
	}
	f.cfg.OTP = TOTPProvider{}
	if _, err := f.EnableTwoFactor(ctx, "1"); err != nil {
		t.Fatal(err)
	}
	f.cfg.OTP = brokenOTP{errInjectedIO}
	requireRefusal(t, f.ConfirmTwoFactor(ctx, "1", "client", "123456"), 422, "code")
	_, err := f.ChallengeTwoFactor(ctx, "", "client", "123456", "")
	requireRefusal(t, err, 422, "code")
	q := request{Server: f.Server, body: object{"code": "123456"}}
	if err = q.withTransaction(ctx, func() error {
		token, err := putChallenge(q.tx, "otp", nil, nil, q.now, 300, []byte("orphan"))
		if err != nil {
			return err
		}
		q.body["challenge_token"] = token
		_, bad, err := q.verifyFactor("", recoveryCheck{})
		if bad == nil || bad.Fields["challenge_token"] == "" {
			t.Fatal("accepted ownerless challenge", err)
		}
		_, err = q.tx.Exec("UPDATE lukk_users SET confirmed=? WHERE id=1", q.now)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err = q.withTransaction(ctx, func() error {
		_, bad, err := q.verifyFactor("1", recoveryCheck{id: 1, handle: "changed"})
		if bad == nil || bad.Status != 422 {
			t.Fatal("accepted stale recovery lookup", err)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	f.cfg.Lockouts = lockAfterRead{}
	_, err = f.ChallengeTwoFactor(ctx, "1", "client", "123456", "")
	requireRefusal(t, err, 423, "code")
}

// Simulate an owner disappearing between the user lock and the challenge
// re-read. Both rows are real, but the second query sees the orphaned row.
func TestPendingFactorLosesOwner(t *testing.T) {
	ctx := t.Context()
	var orphan []byte
	redirected := false
	d := failureDatabase(t, func(query string, args []driver.NamedValue) error {
		if orphan != nil && strings.HasPrefix(query, "SELECT user_id,family,external_binding,payload,expires FROM lukk_challenges") {
			args[1].Value = orphan
			redirected = true
		}
		return nil
	})
	s, err := NewWithDatabase(d, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	f := serveFixture(t, s)
	f.register(t)
	q := request{Server: s}
	err = q.withAccount(ctx, 1, "", func() error {
		token, err := putChallenge(q.tx, "otp", &q.a.id, nil, q.now, 300, []byte("bound"))
		if err != nil {
			return err
		}
		missing, err := putChallenge(q.tx, "otp", nil, nil, q.now, 300, []byte("unbound"))
		if err != nil {
			return err
		}
		orphan = q.bucket(missing)
		q.otpOwner = q.a.id
		q.body = object{"challenge_token": token}
		_, bad, err := q.verifyFactor("", recoveryCheck{})
		if !redirected || bad == nil || bad.Fields["challenge_token"] == "" {
			t.Fatal("ownerless challenge accepted", err)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestChallengeDeadlineAfterLock(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"otp", "confirmation", "passkey"} {
		t.Run(kind, func(t *testing.T) {
			var f *fixture
			waited := false
			d := failureDatabase(t, func(query string, _ []driver.NamedValue) error {
				if strings.HasPrefix(query, "SELECT user_id,family,external_binding,payload,expires FROM lukk_challenges") {
					f.nowAt = f.nowAt.Add(time.Minute)
					waited = true
				}
				return nil
			})
			s, err := NewWithDatabase(d, testConfig())
			if err != nil {
				t.Fatal(err)
			}
			f = serveFixture(t, s)
			access, _ := f.register(t)
			q := request{Server: s, claims: f.verify(access)}
			err = q.withAccount(t.Context(), 1, "", func() error {
				token, err := putChallenge(q.tx, kind, &q.a.id, q.claims, q.now, 10, nil)
				if err != nil {
					return err
				}
				if kind == "confirmation" {
					refusal, err := q.checkProof(1, token)
					if err != nil || refusal == nil || refusal.Status != 423 {
						t.Fatal("expired confirmation accepted", err)
					}
				} else if _, err := getChallenge(q.tx, kind, token, q.now, true); !errors.Is(err, sql.ErrNoRows) {
					t.Fatal("expired challenge accepted", err)
				}
				var count int
				if err := q.tx.QueryRow("SELECT count(*) FROM lukk_challenges WHERE digest=?", q.bucket(token)).Scan(&count); err != nil || count != 1 {
					t.Fatal("expired challenge spent", err)
				}
				return nil
			})
			if err != nil || !waited {
				t.Fatal("missed challenge lock", err)
			}
		})
	}
}
