//go:build integration

package lukk

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/stsepelin/lukk-go/models"
	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func requireRefusal(t *testing.T, err error, status int, field string) *AuthError {
	t.Helper()
	var refusal *AuthError
	if !errors.As(err, &refusal) || refusal.StatusCode() != status || field != "" && refusal.Fields[field] == "" {
		t.Fatalf("expected refusal %d on %q, got %v", status, field, err)
	}
	return refusal
}

func TestAuthenticationActions(t *testing.T) {
	ctx := t.Context()
	const caller = "192.0.2.1"
	f := setup(t, func(c *Config) {
		c.LoginTimebox = time.Millisecond
		c.TwoFactor = true
		c.Hooks.RegisterValidation = func(ctx context.Context, fields object) map[string]string {
			if fields["invite"] != "allowed" {
				return map[string]string{"invite": "Invitation required"}
			}
			return nil
		}
	})
	in := Registration{Name: "User", Email: "user@example.com", Password: "password", PasswordConfirmation: "password"}
	_, err := f.Register(ctx, caller, in)
	requireRefusal(t, err, 422, "invite")
	in.Extra = object{"email": "bad", "invite": "allowed"}
	registered, err := f.Register(ctx, caller, in)
	if err != nil || !registered.Registered || registered.Pair == nil {
		t.Fatalf("registration failed: %v", err)
	}
	_, err = f.Register(ctx, caller, in)
	requireRefusal(t, err, 422, "email")
	a := registered.Pair.AccessToken
	proof := f.call(t, 200, "POST", "/auth/confirm-password", creds(), a, "")["confirmation_token"].(string)
	setup := f.call(t, 200, "POST", "/auth/two-factor", nil, a, proof)
	uri, err := url.Parse(setup["otpauth_uri"].(string))
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(uri.Query().Get("secret"), f.nowAt)
	if err != nil {
		t.Fatal(err)
	}
	f.call(t, 204, "POST", "/auth/two-factor/confirm", object{"code": code}, a, proof)
	result, err := f.Attempt(ctx, caller, in.Email, in.Password)
	if err != nil || result.Pair != nil || result.ChallengeToken == "" {
		t.Fatalf("missing second factor: %v", err)
	}
	input := Challenge{Token: result.ChallengeToken, Code: code}
	_, err = f.CompleteChallenge(ctx, caller, input)
	requireRefusal(t, err, 422, "code")
	input.Code = ""
	input.RecoveryCode = setup["recovery_codes"].([]any)[0].(string)
	pair, err := f.CompleteChallenge(ctx, caller, input)
	if err != nil {
		t.Fatal(err)
	}
	f.call(t, 200, "GET", "/user", nil, pair.AccessToken, "")
	_, err = f.CompleteChallenge(ctx, caller, input)
	requireRefusal(t, err, 422, "challenge_token")
}

func TestActionRefusalsShareHTTPLimits(t *testing.T) {
	ctx := t.Context()
	f := setup(t, func(c *Config) {
		c.LoginTimebox = time.Millisecond
		c.RegisterOnly = true
		c.LockoutAttempts = 1
		c.ReleaseAfter = 70
	})
	in := Registration{Name: "User", Email: "user@example.com", Password: "password", PasswordConfirmation: "password"}
	result, err := f.Register(ctx, "client", in)
	if err != nil || result.Pair != nil || !result.Registered {
		t.Fatalf("register only: %v", err)
	}
	_, err = f.Attempt(ctx, "client", in.Email, "wrong")
	requireRefusal(t, err, 422, "email")
	f.call(t, 423, "POST", "/auth/login", creds(), "", "")
	_, err = f.Attempt(ctx, "other", in.Email, in.Password)
	if requireRefusal(t, err, 423, "email").RetryAfter != 70*time.Second {
		t.Fatal("missing lock expiry")
	}
	f.nowAt = f.nowAt.Add(71 * time.Second)
	login, err := f.Attempt(ctx, "other", in.Email, in.Password)
	if err != nil || login.Pair == nil {
		t.Fatalf("login after release: %v", err)
	}
}

func TestLaravelGuardAndLoginLifecycle(t *testing.T) {
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	cfg.Hashing.Rounds = 5
	cfg.App.Name = "Lukk Test App"
	c := testConfig()
	c.PasswordCost = 0
	c.Limits = map[string]RateLimit{"login": {Attempts: 1, DecaySeconds: 40}}
	var events []string
	client := laraveltest.New(t, laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: c}}, Listeners: []laravel.Listener{
		laravel.Listen(func(ctx context.Context, e auth.AttemptingLogin) error {
			events = append(events, "attempt")
			return nil
		}),
		laravel.Listen(func(ctx context.Context, e auth.CredentialsValidated[Principal]) error {
			events = append(events, "valid")
			return nil
		}),
		laravel.Listen(func(ctx context.Context, e auth.LoginFailed[Principal]) error {
			if e.User == nil || e.User.ID != 1 || e.User.AuthPassword() != "" || e.Login != "user@example.com" {
				t.Error("wrong refusal identity")
			}
			events = append(events, "failed")
			return nil
		}),
		laravel.Listen(func(ctx context.Context, e auth.LoginThrottled) error {
			if e.IP != "caller" || e.RetryAfter < 39*time.Second {
				t.Error("wrong throttle metadata")
			}
			events = append(events, "limited")
			return nil
		}),
		laravel.Listen(func(ctx context.Context, e auth.LoggedIn[Principal]) error {
			if db.InTransaction(ctx) || e.User.FamilyID == "" || e.User.AuthPassword() != "" {
				t.Error("login event before commit or unsafe principal")
			}
			events = append(events, "login")
			return nil
		}),
		laravel.Listen(func(ctx context.Context, e auth.UserAuthenticated[Principal]) error {
			events = append(events, "authenticated")
			return nil
		}),
	}, Routes: laravel.Routes{API: func(router *routing.Router, _ *config.Config) {
		router.Get("/protected", func(r *web.Request) *web.Response {
			return From(r).Protect(func(r *web.Request, p Principal) *web.Response {
				if auth.ID(r) != p.AuthIdentifier() || auth.User[Principal](r).FamilyID != p.FamilyID || r.User[Principal]().EmailForVerification() != "user@example.com" {
					t.Error("guard lost principal")
				}
				return (auth.RequireVerifiedEmail{}).Handle(r, func(*web.Request) *web.Response { return web.NoContent() })
			})(r)
		})
	}}}, laraveltest.RefreshDatabase)
	ctx := client.Context()
	client.GetJSON("/api/protected").AssertStatus(401).AssertHeader("WWW-Authenticate", "Bearer")
	client.PostJSON("/auth/register", creds()).AssertOK()
	user, err := model.Find[models.User](ctx, 1)
	if err != nil || user.HasVerifiedEmail() || user.AuthIdentifier() != "1" || user.EmailForVerification() != "user@example.com" || !hash.Check("password", user.AuthPassword()) || !strings.HasPrefix(user.AuthPassword(), "$2y$05$") {
		t.Fatal("Laravel user or hash configuration", err)
	}
	s := From(ctx)
	if s.cfg.OTPIssuer != cfg.App.Name || s.cfg.RPName != cfg.App.Name {
		t.Fatal("authenticator and passkey labels should default to the application name")
	}
	_, err = s.Attempt(ctx, "caller", user.EmailForVerification(), "wrong")
	requireRefusal(t, err, 422, "email")
	_, err = s.Attempt(ctx, "caller", user.EmailForVerification(), "password")
	requireRefusal(t, err, 429, "email")
	pair := client.PostJSON("/auth/login", creds()).AssertOK().JSON[TokenPair]()
	client.WithToken(pair.AccessToken).GetJSON("/api/protected").AssertStatus(403)
	if _, err = db.Exec(ctx, "UPDATE lukk_users SET verified=1 WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	client.WithToken(pair.AccessToken).GetJSON("/api/protected").AssertStatus(204)
	client.PostJSON("/auth/refresh", object{"refresh_token": pair.RefreshToken}).AssertOK()
	if !slices.Equal(events, []string{"login", "authenticated", "attempt", "failed", "limited", "attempt", "valid", "login", "authenticated", "authenticated", "authenticated"}) {
		t.Fatal(events)
	}
}

func TestRetryAfterPrecision(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		status int
		wait   time.Duration
		want   string
	}{
		{"default throttle", 429, 0, "1"},
		{"negative throttle", 429, -time.Second, "1"},
		{"fraction", 429, time.Millisecond, "1"},
		{"round up", 429, time.Second + 1, "2"},
		{"whole lockout", 423, 2 * time.Second, "2"},
		{"manual lockout", 423, 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := &AuthError{Status: tc.status, RetryAfter: tc.wait}
			if got := e.Respond(nil).Header.Get("Retry-After"); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
