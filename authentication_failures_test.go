//go:build integration

package lukk

import (
	"context"
	"database/sql/driver"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

// Fail successive database calls, including BEGIN and COMMIT, then retry
// the same operation on the same connection. This checks both error
// propagation and rollback: a spent proof, partially created account or
// lost recovery code would make the next attempt fail even without a fault.
type storageFault struct {
	remaining int
	failed    string
}

var errInjectedIO = errors.New("injected storage failure")

func (s *storageFault) check(query string, _ []driver.NamedValue) error {
	if s.remaining > 0 {
		s.remaining--
		if s.remaining == 0 {
			s.failed = query
			return errInjectedIO
		}
	}
	return nil
}
func (s *storageFault) retry(t *testing.T, name string, run func() error, optional ...string) {
	t.Helper()
	for n := 1; n <= 128; n++ {
		s.remaining = n
		s.failed = ""
		err := run()
		s.remaining = 0
		if s.failed == "" {
			if err != nil {
				t.Fatalf("%s failed on retry %d: %v", name, n, err)
			}
			if n == 1 {
				t.Fatalf("%s did not access storage", name)
			}
			return
		}
		if slices.Contains(optional, s.failed) {
			if err != nil {
				t.Fatalf("%s failed on optional write %s: %v", name, s.failed, err)
			}
			continue
		}
		if !errors.Is(err, errInjectedIO) {
			t.Fatalf("%s failed to propagate storage error on call %d (%s): %v", name, n, s.failed, err)
		}
	}
	t.Fatalf("%s did not converge", name)
}
func faultFixture(t *testing.T, configure func(*Config)) (*fixture, *storageFault) {
	t.Helper()
	fault := &storageFault{}
	d := failureDatabase(t, fault.check)
	c := testConfig()
	c.Issuer = "https://test.example"
	c.RateMultiplier = 100
	c.EncryptionKey = []byte(secret()[:32])
	c.NoLoginTimebox = true
	c.LoginTimebox = 0
	c.NoResetTimebox = true
	c.ResetTimebox = 0
	if configure != nil {
		configure(&c)
	}
	server, err := NewWithDatabase(d, c)
	if err != nil {
		t.Fatal(err)
	}
	return serveFixture(t, server), fault
}
func TestAuthenticationStorageFailures(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	var verification, reset *url.URL
	f, fault := faultFixture(t, func(c *Config) {
		c.EmailVerification = true
		c.AuthURL = c.Issuer + "/auth"
		c.URLKey = secret()
		c.PasswordReset = true
		c.ResetURL = c.Issuer + "/reset"
		c.Notify = func(_ context.Context, _, kind, link string) error {
			u, err := url.Parse(link)
			if kind == "reset" {
				reset = u
			} else {
				verification = u
			}
			return err
		}
	})
	const email = "user@example.com"
	var access string
	fault.retry(t, "register", func() error {
		result, err := f.Register(ctx, "client", Registration{Name: "User", Email: email, Password: "password", PasswordConfirmation: "password"})
		if err != nil && result.Pair != nil {
			t.Fatal("registration leaked a session")
		}
		if err == nil {
			access = result.Pair.AccessToken
		}
		return err
	})
	fault.retry(t, "resend", func() error { return f.SendEmailVerification(ctx, "client", access) })
	fault.retry(t, "verify", func() error { return f.VerifyEmail(ctx, "client", verification) })
	f.cfg.PasswordCost = 5
	fault.retry(t, "login", func() error {
		result, err := f.Attempt(ctx, "client", email, "password")
		if err != nil && result.Pair != nil {
			t.Fatal("failed login leaked a session")
		}
		if err == nil {
			access = result.Pair.AccessToken
		}
		return err
	}, "UPDATE lukk_users SET password=? WHERE id=? AND password=?")
	f.cfg.LockoutAttempts = 100
	fault.retry(t, "confirm", func() error {
		proof, err := f.ConfirmPassword(ctx, "client", access, "password")
		if err != nil && proof != "" {
			t.Fatal("failed confirmation leaked a proof")
		}
		return err
	})
	fault.retry(t, "change", func() error {
		return f.ChangePassword(ctx, "client", access, PasswordChange{"password", "replacement", "replacement"})
	})
	fault.retry(t, "send reset", func() error { return f.SendResetLink(ctx, "client", email) })
	fault.retry(t, "reset", func() error {
		return f.ResetPassword(ctx, "client", PasswordReset{email, reset.Query().Get("token"), "updated123", "updated123"})
	})
	f.call(t, 200, "POST", "/auth/login", object{"email": email, "password": "updated123"}, "", "")
}
func TestFactorStorageFailures(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f, fault := faultFixture(t, func(c *Config) { c.TwoFactor = true; c.LockoutAttempts = 100 })
	access, _ := f.register(t)
	var enrollment Enrollment
	fault.retry(t, "enable", func() error {
		var err error
		enrollment, err = f.EnableTwoFactor(ctx, "1")
		if err != nil && len(enrollment.RecoveryCodes) > 0 {
			t.Fatal("exposed uncommitted codes")
		}
		return err
	})
	uri, err := url.Parse(enrollment.URI)
	if err != nil {
		t.Fatal(err)
	}
	otp := func() string {
		value, err := totp.GenerateCode(uri.Query().Get("secret"), f.nowAt)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	fault.retry(t, "confirm", func() error { return f.ConfirmTwoFactor(ctx, "1", "client", otp()) })
	fault.retry(t, "count", func() error { _, err := f.CountRecoveryCodes(ctx, access); return err })
	f.nowAt = f.nowAt.Add(30 * time.Second)
	fault.retry(t, "challenge", func() error { _, err := f.ChallengeTwoFactor(ctx, "1", "client", otp(), ""); return err })
	login, err := f.Attempt(ctx, "client", "user@example.com", "password")
	if err != nil {
		t.Fatal(err)
	}
	fault.retry(t, "recovery", func() error {
		_, err := f.VerifyTwoFactorChallenge(ctx, "client", Challenge{Token: login.ChallengeToken, RecoveryCode: enrollment.RecoveryCodes[0]})
		return err
	})
	fault.retry(t, "disable", func() error { _, err := f.DisableTwoFactor(ctx, "1", ""); return err })
}
func TestAccountStorageFailures(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f, fault := faultFixture(t, func(c *Config) { c.Hooks.DeleteUserUsing = func(context.Context, Principal) error { return nil } })
	f.register(t)
	fault.retry(t, "export", func() error {
		data, err := f.ExportAccount(ctx, "1")
		if err != nil && data != nil {
			t.Fatal("returned partial export")
		}
		return err
	})
	fault.retry(t, "dispose", func() error { return f.DeleteAccount(ctx, "1") })
}
func TestPasskeyStorageFailures(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f, fault := faultFixture(t, func(c *Config) { keyConfig(c); c.LockoutAttempts = 100 })
	key, access, proof := keyAccount(t, f)
	var opts *PasskeyCreationOptions
	fault.retry(t, "registration options", func() error {
		var err error
		opts, err = f.StartPasskeyRegistration(ctx, access, proof)
		return err
	})
	credential := key.wire(t, opts.Challenge, true)
	fault.retry(t, "register key", func() error { return f.FinishPasskeyRegistration(ctx, access, proof, "key", credential) })
	fault.retry(t, "login options", func() error { _, err := f.StartPasskeyLogin(ctx, "client"); return err })
	login := key.assertion(t, f, "")
	fault.retry(t, "login", func() error { _, err := f.FinishPasskeyLogin(ctx, "client", login); return err })
	fault.retry(t, "confirmation options", func() error { _, err := f.StartPasskeyConfirmation(ctx, "client", access); return err })
	step := key.assertion(t, f, access)
	fault.retry(t, "confirm", func() error { _, err := f.FinishPasskeyConfirmation(ctx, "client", access, step); return err })
	fault.retry(t, "list", func() error { _, err := f.ListPasskeys(ctx, access); return err })
	fault.retry(t, "delete", func() error { return f.DeletePasskey(ctx, access, proof, credential["id"].(string)) })
}
func TestHTTPStorageFailures(t *testing.T) {
	t.Parallel()
	f, fault := faultFixture(t, func(c *Config) {
		keyConfig(c)
		c.PasswordReset = true
		c.ResetURL = c.Issuer + "/reset"
		c.Notify = func(context.Context, string, string, string) error { return nil }
	})
	access, refresh := f.register(t)
	proof, err := f.ConfirmPassword(t.Context(), "client", access, "password")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, method, path string
		body               object
		status             int
	}{
		{"export", "GET", "account/export", nil, 200},
		{"keys", "GET", "passkeys", nil, 200},
		{"login options", "POST", "passkeys/login-options", nil, 200},
		{"send reset", "POST", "forgot-password", creds(), 200},
		{"rotate", "POST", "refresh", object{"refresh_token": refresh}, 200},
	} {
		t.Run(test.name, func(t *testing.T) {
			fault.retry(t, test.name, func() error {
				r := f.send(test.method, "/auth/"+test.path, test.body, access, proof)
				if fault.failed != "" {
					if r.Code != 500 || strings.Contains(r.Body.String(), errInjectedIO.Error()) {
						t.Fatalf("expected sanitized 500 on %s, got %d", fault.failed, r.Code)
					}
					return errInjectedIO
				}
				if r.Code != test.status {
					t.Fatalf("final retry status %d", r.Code)
				}
				return nil
			})
		})
	}
}

func TestPasswordFailureBoundaries(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f, fault := faultFixture(t, nil)
	email := "user@example.com"
	access, _ := f.register(t)
	f.cfg.PasswordCost = 32
	for _, run := range []func() error{
		func() error {
			_, err := f.Register(ctx, "client", Registration{Name: "Other", Email: "other@example.com", Password: "password", PasswordConfirmation: "password"})
			return err
		},
		func() error {
			return f.ChangePassword(ctx, "client", access, PasswordChange{"password", "replacement", "replacement"})
		},
	} {
		var refusal *AuthError
		if err := run(); err == nil || errors.As(err, &refusal) {
			t.Fatal("bcrypt error lost", err)
		}
	}
	// Feature/LoginTest.php:1092. An optional upgrade cannot invalidate a
	// password that has already verified in full.
	if result, err := f.Attempt(ctx, "client", email, "password"); err != nil || result.Pair == nil {
		t.Fatal("automatic rehash failure prevented login", err)
	}
	f.cfg.PasswordCost = 4
	fault.retry(t, "duplicate check", func() error {
		_, err := f.Register(ctx, "client", Registration{Email: email})
		if refusal, ok := err.(*AuthError); ok && refusal.Fields["email"] != "" {
			return nil
		}
		return err
	})
	if _, err := f.db.Exec(ctx, "UPDATE lukk_users SET password=?", []byte("malformed")); err != nil {
		t.Fatal(err)
	}
	_, err := f.Attempt(ctx, "client", email, "password")
	requireRefusal(t, err, 422, "email")
}

func TestPartialPasswordRechecksBudgetUnderLock(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f, fault := faultFixture(t, func(c *Config) { c.LockoutAttempts = 100 })
	full := strings.Repeat("x", 72)
	email := "user@example.com"
	if _, err := f.Register(ctx, "client", Registration{Name: "Test", Email: email, Password: full, PasswordConfirmation: full}); err != nil {
		t.Fatal(err)
	}
	fault.retry(t, "legacy password refusal", func() error {
		_, err := f.Attempt(ctx, "caller", email, full+"y")
		if refusal, ok := err.(*AuthError); ok && refusal.Fields["email"] == partialPasswordMessage {
			return nil
		}
		return err
	})
	q := request{Server: f.Server, body: object{"email": email, "password": full + "y"}, caller: "concurrent"}
	if err := q.preparePassword(ctx, "login"); err != nil {
		t.Fatal(err)
	}
	f.cfg.RateMultiplier = 1
	if err := q.consume(ctx, q.loginKeys()[0], 1); err != nil {
		t.Fatal(err)
	}
	f.cfg.Limits = map[string]RateLimit{"login": {Attempts: 1, DecaySeconds: 60}}
	_, err := q.completeLogin(ctx, q.verifyCredentials)
	requireRefusal(t, err, 429, "")
}
