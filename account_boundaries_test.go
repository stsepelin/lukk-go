//go:build integration

package lukk

import (
	"context"
	"database/sql"
	"errors"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/web"
)

type familyOnlyStore struct{ RefreshTokenRepository }
type foreignHistory struct{ DatabaseRefreshTokens }

func (foreignHistory) HistoryForUser(context.Context, string, int64) ([]models.SessionRecord, error) {
	return []models.SessionRecord{{GuardName: "other", ID: "foreign", UserID: 1}}, nil
}

type failFamilyRevoke struct{ DatabaseRefreshTokens }

func (failFamilyRevoke) RevokeUserFamilies(context.Context, string, int64, string, int64) error {
	return errInjectedIO
}

type wrongOwner struct{ DatabaseUsers }

func (wrongOwner) FindByID(context.Context, int64) (models.User, error) {
	return models.User{ID: 2}, nil
}
func (wrongOwner) FindForReset(context.Context, string) (models.User, error) {
	email := "elsewhere@example.com"
	return models.User{ID: 2, Email: &email}, nil
}

func TestAccountRepositoryBoundaries(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f, fault := faultFixture(t, nil)
	access, _ := f.register(t)
	f.cfg.RefreshTokens = familyOnlyStore{DatabaseRefreshTokens{}}
	fault.retry(t, "history fallback", func() error {
		data, err := f.ExportAccount(ctx, "1")
		if err == nil && len(data["sessions"].([]object)) != 1 {
			t.Fatal("missing session")
		}
		return err
	})
	f.cfg.RefreshTokens = foreignHistory{}
	if data, err := f.ExportAccount(ctx, "1"); err == nil || data != nil {
		t.Fatal("accepted foreign session history")
	}
	f.cfg.RefreshTokens = failFamilyRevoke{}
	proof, err := f.ConfirmPassword(ctx, "client", access, "password")
	if err != nil {
		t.Fatal(err)
	}
	if res := f.send("DELETE", "/auth/account", nil, access, proof); res.Code != 500 {
		t.Fatal(res.Code)
	}
	f.cfg.RefreshTokens = DatabaseRefreshTokens{}
	q := request{Server: f.Server}
	if err = q.withAccount(ctx, 1, "", func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.Exec(ctx, "UPDATE lukk_users SET handle=? WHERE id=1", secret()); err != nil {
		t.Fatal(err)
	}
	if err = q.erase(ctx); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatal("stale deletion", err)
	}
	if _, err = f.ExportAccount(ctx, "1"); err != nil {
		t.Fatal(err)
	}
	f.cfg.Users = wrongOwner{}
	if err = q.erase(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("failed to recheck erasure owner", err)
	}
	if _, err = f.ExportAccount(ctx, "1"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("mismatched user", err)
	}
	if err = q.withTransaction(ctx, func() error { _, err := accountFromUser(q.tx, models.User{}); return err }); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("empty subject", err)
	}
	if (challenge{}).matches(f.Server, 1, nil) {
		t.Fatal("anonymous proof matched")
	}
}

func TestDisabledActions(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) {
		c.Registration = false
		c.DisableRoutes = true
		c.DisableChangePassword = true
		c.DisableTwoFactor = true
	})
	ctx := t.Context()
	if r := f.send("GET", "/auth/jwks", nil, "", ""); r.Code != 404 {
		t.Fatal(r.Code)
	}
	_, registerErr := f.Register(ctx, "client", Registration{})
	_, factorErr := f.EnableTwoFactor(ctx, "1")
	_, countErr := f.CountRecoveryCodes(ctx, "")
	_, challengeErr := f.ChallengeTwoFactor(ctx, "1", "client", "123456", "")
	for _, err := range []error{registerErr, factorErr, countErr, challengeErr, f.SendResetLink(ctx, "client", ""), f.VerifyEmail(ctx, "client", nil), f.SendEmailVerification(ctx, "client", ""), f.ChangePassword(ctx, "client", "", PasswordChange{}), f.SetAbilities(ctx, 1, nil)} {
		if err == nil || !strings.Contains(err.Error(), "disabled") {
			t.Errorf("want disabled: %v", err)
		}
	}
	f.cfg.Abilities = true
	if err := f.SetAbilities(ctx, 1, []string{"invalid ability"}); err == nil {
		t.Fatal("accepted invalid grant")
	}
}

func TestRequestAndResponseFailures(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	r := httptest.NewRequest("POST", "/auth/register", strings.NewReader("{"))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, r)
	if rec.Code < 400 || rec.Code >= 500 {
		t.Fatal("invalid body", rec.Code)
	}
	broken := httptest.NewRequest("POST", "/auth/register", strings.NewReader("{"))
	broken.Header.Set("Content-Type", "application/json")
	q := request{Server: f.Server, r: web.NewRequest(broken)}
	if _, err := q.dispatch(public, false, "register", register); err == nil {
		t.Fatal("accepted malformed registration")
	}
	f.cfg.Responses.Register = func(*web.Request, LoginResult) *web.Response { return nil }
	if res := f.send("POST", "/auth/register", creds(), "", ""); res.Code != 500 {
		t.Fatal("nil response", res.Code)
	}
	f.cfg.Responses.Register = nil
	access := f.call(t, 200, "POST", "/auth/login", creds(), "", "")["access_token"].(string)
	proof, err := f.ConfirmPassword(t.Context(), "client", access, "password")
	if err != nil {
		t.Fatal(err)
	}
	f.cfg.Limits = map[string]RateLimit{"confirm": {Attempts: 1, DecaySeconds: 60}}
	f.call(t, 429, "GET", "/auth/account/export", nil, access, proof)
	f.cfg.TokenVerifier = verifyFunc(func(context.Context, string) (*AccessClaims, error) { return nil, errInjectedIO })
	if res := f.send("POST", "/auth/logout", object{}, access, ""); res.Code != 500 {
		t.Fatal("logout", res.Code)
	}
}

func TestVerificationAndNotificationFailures(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t, func(c *Config) {
		c.EmailVerification = true
		c.AuthURL = c.Issuer + "/auth"
		c.URLKey = secret()
		c.Notify = func(context.Context, string, string, string) error { return errInjectedIO }
	})
	for _, path := range []string{"/wrong", "/auth/email/verify/1"} {
		link, err := f.links.TemporarySignedURL(path, time.Minute, nil)
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(link)
		if err != nil {
			t.Fatal(err)
		}
		requireRefusal(t, f.VerifyEmail(ctx, "caller", u), 403, "")
	}
	key := f.links.Key
	f.links.Key = ""
	if _, err := f.Register(ctx, "client", Registration{Name: "User", Email: "user@example.com", Password: "password", PasswordConfirmation: "password"}); err == nil {
		t.Fatal("registration with unsigned verification link")
	}
	f.links.Key = key
	f.register(t)
}

func TestResetChecksEmailAndPasskeysAtomically(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	var reset *url.URL
	f, fault := faultFixture(t, func(c *Config) {
		keyConfig(c)
		c.RateMultiplier = 100
		c.PasswordReset = true
		c.ResetURL = c.Issuer + "/reset"
		c.RevokePasskeysOnReset = true
		c.PreserveSessionsOnReset = true
		c.Notify = func(_ context.Context, _, _, link string) error {
			var err error
			reset, err = url.Parse(link)
			return err
		}
	})
	key, access, proof := keyAccount(t, f)
	if err := key.enroll(t, f, access, proof); err != nil {
		t.Fatal(err)
	}
	const email = "user@example.com"
	f.cfg.Users = wrongOwner{}
	if err := f.SendResetLink(ctx, "client", email); err != nil || reset != nil {
		t.Fatal("wrong reset recipient", err)
	}
	f.cfg.Users = DatabaseUsers{}
	if err := f.SendResetLink(ctx, "client", email); err != nil || reset == nil {
		t.Fatal(err)
	}
	in := PasswordReset{"wrong@example.com", reset.Query().Get("token"), "replacement", "replacement"}
	requireRefusal(t, f.ResetPassword(ctx, "client", in), 422, "email")
	in.Email = email
	f.cfg.Users = wrongOwner{}
	requireRefusal(t, f.ResetPassword(ctx, "client", in), 422, "email")
	f.cfg.Users = DatabaseUsers{}
	fault.retry(t, "reset with credential deletion", func() error { return f.ResetPassword(ctx, "client", in) })
	if p, err := f.ClaimSession(ctx, access); err != nil || p == nil {
		t.Fatal("session lost", err)
	}
	var count int
	if err := f.row(ctx, "SELECT COUNT(*) FROM lukk_credentials").Scan(&count); err != nil || count != 0 {
		t.Fatal("passkey survived reset", err)
	}
}

func TestErasureWaitsForOuterCommit(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"http commit", "http rollback", "action commit", "action rollback"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			f := setup(t, nil)
			access, _ := f.register(t)
			proof, err := f.ConfirmPassword(ctx, "client", access, "password")
			if err != nil {
				t.Fatal(err)
			}
			tx, err := f.db.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			scoped := *f.Server
			scoped.db = tx
			if strings.HasPrefix(mode, "http") {
				serveFixture(t, &scoped).call(t, 204, "DELETE", "/auth/account", nil, access, proof)
			} else if err := scoped.DeleteAccount(tx.Context(ctx), "1"); err != nil {
				t.Fatal(err)
			}
			var present int
			if err = tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM lukk_users WHERE id=1").Scan(&present); err != nil || present != 1 {
				t.Fatal("account erased before outer commit", err)
			}
			if strings.HasSuffix(mode, "rollback") {
				if err := tx.Rollback(ctx); err != nil {
					t.Fatal(err)
				}
				if p, err := f.ClaimSession(ctx, access); err != nil || p == nil {
					t.Fatal("rollback lost account or session", err)
				}
				return
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal("commit failed", err)
			}
			if _, err := f.ExportAccount(ctx, "1"); !errors.Is(err, sql.ErrNoRows) {
				t.Fatal("account survived commit", err)
			}
		})
	}
}

func TestErasurePublishesInterveningSession(t *testing.T) {
	t.Parallel()
	for _, fail := range []bool{false, true} {
		ctx := t.Context()
		d := newSessionDenylist()
		f := setup(t, func(c *Config) { c.Denylist = d })
		f.register(t)
		q := request{Server: f.Server}
		if err := q.withAccount(ctx, 1, "", func() error { return q.revokeFamilies("") }); err != nil {
			t.Fatal(err)
		}
		pair, err := f.StartSession(ctx, 1, nil)
		if err != nil {
			t.Fatal(err)
		}
		id := f.verify(pair.AccessToken).Family
		if fail {
			d.writeErr = errInjectedIO
		}
		err = q.erase(ctx)
		if fail {
			if !errors.Is(err, errInjectedIO) {
				t.Fatal("revocation failure ignored", err)
			}
			if _, err := f.ExportAccount(ctx, "1"); err != nil {
				t.Fatal("erasure committed on error", err)
			}
		} else if err != nil || d.families[id].IsZero() {
			t.Fatal("late sign-in still valid at shared verifier", err)
		}
	}
}
