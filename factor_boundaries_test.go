//go:build integration

package lukk

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"slices"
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

type incompleteOTP struct{ TOTPProvider }

func (incompleteOTP) Generate(string, string) (string, string, error) { return "secret", "", nil }
func TestPartialEnrollment(t *testing.T) {
	f := setup(t, func(c *Config) { c.TwoFactor = true; c.OTP = incompleteOTP{} })
	f.register(t)
	if _, err := f.EnableTwoFactor(t.Context(), "1"); err == nil || err.Error() != "incomplete two-factor provisioning data" {
		t.Fatal("missing URI", err)
	}
	if _, err := (TOTPProvider{}).Validate(" AAAAAAAAAAAAAAAA", "000000", time.Now()); err == nil {
		t.Fatal("accepted leading whitespace")
	}
}

func TestLockEventSubjectAndForkFailure(t *testing.T) {
	q := request{Server: &Server{}, a: &account{id: 7, subject: "mapped"}}
	q.record(Event{Kind: AccountLocked, Purpose: "login"})
	if q.events[0].Subject != "id:mapped" {
		t.Fatal("lost mapped lockout subject")
	}
	q.cfg.Hooks.OnEvent = func(context.Context, Event) { panic("sensitive") }
	if err := q.publishCommitted(t.Context(), Event{Kind: RefreshFamilyForked}); err == nil || err.Error() != "refresh fork listener panicked" {
		t.Fatal("lost listener failure", err)
	}
}

type repeatedCode struct {
	TOTPProvider
	first, last int64
}

func (p repeatedCode) Validate(_, code string, at time.Time) (bool, error) {
	step := at.Unix() / 30
	return code == "123456" && (step == p.first || step == p.last), nil
}

func TestConsumedOTPStepCannotMatchAgain(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { c.TwoFactor = true })
	current := f.now().Unix() / 30
	last := current - 1
	a := &account{handle: secret(), lastStep: &last}
	a.totp = f.sealImportedFactor(importedSeed, nil, a.handle)
	tx, err := f.begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	q := request{Server: f.Server, a: a, tx: tx}
	for _, next := range []int64{current, current + 1} {
		f.cfg.OTP = repeatedCode{first: last, last: next}
		if ok, err := q.checkCode("123456"); ok || err != nil {
			t.Fatal("accepted a code from a consumed step", next, err)
		}
	}
}

func TestTOTPSeedAlphabet(t *testing.T) {
	t.Parallel()
	for _, seed := range []string{"AZaz27AZaz27AZaz", "azazazazazazazaz"} {
		if _, err := (TOTPProvider{}).Validate(seed, "000000", time.Unix(30, 0)); err != nil {
			t.Fatal("valid Base32 seed rejected", err)
		}
	}
}

type observedOTP struct {
	TOTPProvider
	steps []int64
}

func (o *observedOTP) Validate(_, _ string, at time.Time) (bool, error) {
	o.steps = append(o.steps, at.Unix()/30)
	return false, nil
}

func TestFactorWindowOrder(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { c.TwoFactor = true })
	now := f.now().Unix() / 30
	a := &account{handle: secret()}
	a.totp = f.sealImportedFactor(importedSeed, nil, a.handle)
	q := request{Server: f.Server, a: a}
	otp := &observedOTP{}
	f.cfg.OTP = otp
	check := func(code string, steps ...int64) {
		t.Helper()
		otp.steps = nil
		if ok, err := q.checkCode(code); ok || err != nil || !slices.Equal(otp.steps, steps) {
			t.Fatalf("checked %v want %v, accepted=%v err=%v", otp.steps, steps, ok, err)
		}
	}
	check("")
	check("000000", now, now-1, now+1)
	a.lastStep = &now
	check("000000", now+1)
}

func TestFactorLockoutAndRecoveryOwner(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { c.TwoFactor = true })
	ctx := t.Context()
	f.register(t)
	enrollment, err := f.EnableTwoFactor(ctx, "1")
	if err != nil {
		t.Fatal(err)
	}
	now := f.now().Unix()
	tx, err := f.begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec("UPDATE lukk_users SET confirmed=? WHERE id=1", now); err != nil {
		t.Fatal(err)
	}
	a, err := byID(tx, 1)
	if err != nil {
		t.Fatal(err)
	}
	store := &observedLockouts{LockoutRepository: f.cfg.Lockouts, row: models.Lockout{Locked: &now}}
	f.cfg.Lockouts = store
	f.cfg.LockoutAttempts = 3
	code := enrollment.RecoveryCodes[0]
	verify := func(otp, recovery string, prepared recoveryCheck, status, queries int) {
		t.Helper()
		store.finds = 0
		q := request{Server: f.Server, tx: tx, now: now, body: object{"code": otp, "recovery_code": recovery}}
		_, refusal, err := q.verifyFactor("1", prepared)
		got := 0
		if refusal != nil {
			got = refusal.Status
		}
		if err != nil || got != status || store.finds != queries {
			t.Fatalf("status %d, lookups %d, error %v", got, store.finds, err)
		}
	}
	valid := recoveryCheck{id: a.id, handle: a.handle}
	otp := &observedOTP{}
	f.cfg.OTP = otp
	verify("123456", code, valid, 423, 1)
	if len(otp.steps) != 0 || store.locks != 0 {
		t.Fatal("attempt processed while locked", otp.steps, store.locks)
	}
	verify("", code, recoveryCheck{id: 2, handle: a.handle}, 422, 0)
	verify("", code, recoveryCheck{id: a.id, handle: "changed"}, 422, 0)
	f.cfg.LockoutAttempts = 0
	verify("123456", "", recoveryCheck{id: 2, handle: a.handle}, 422, 0)
	verify("", code, valid, 0, 0)
}

func TestDisableWithoutSeed(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { c.TwoFactor = true })
	ctx := t.Context()
	f.register(t)
	if _, err := f.db.ExecContext(ctx, "UPDATE lukk_users SET confirmed=? WHERE id=1", f.now().Unix()); err != nil {
		t.Fatal(err)
	}
	if confirmed, err := f.DisableTwoFactor(ctx, "1", ""); confirmed || err != nil {
		t.Fatal("missing seed counted as confirmed", err)
	}
}
