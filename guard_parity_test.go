//go:build integration

package lukk

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func TestPerGuardTwoFactor(t *testing.T) {
	primary := testConfig()
	primary.TwoFactor = true
	primary.EncryptionKey = []byte(secret()[:32])
	inherited := testConfig()
	inherited.Path = "staff/auth"
	inherited.Guard, inherited.Audience = "staff", "staff"
	disabled := inherited
	disabled.Path = "limited/auth"
	disabled.Guard, disabled.Audience = "limited", "limited"
	disabled.DisableTwoFactor = true
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	client := laraveltest.New(t, laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: primary, Guards: []Config{inherited, disabled}}}}, laraveltest.RefreshDatabase)
	ctx := client.Context()
	client.PostJSON("/auth/register", creds()).AssertOK()
	s := From(ctx)
	names := GuardNames(ctx)
	if !slices.Equal(names, []string{"api", "staff", "limited"}) || s.GuardName() != names[0] || s.UsernameField() != "email" || s.UsesAbilities() {
		t.Fatal("guard settings", names)
	}
	names[0] = "changed"
	if GuardNames(ctx)[0] != "api" {
		t.Fatal("mutable guard registry")
	}
	limited, err := Guard(ctx, "limited")
	if err != nil || limited.EnforcesTwoFactor() || !s.EnforcesTwoFactor() {
		t.Fatal("unexpected factor policy", err)
	}
	factor, err := s.EnableTwoFactor(ctx, "1")
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse(factor.URI)
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(uri.Query().Get("secret"), s.now())
	if err != nil {
		t.Fatal(err)
	}
	if err = s.ConfirmTwoFactor(ctx, "1", "caller", code); err != nil {
		t.Fatal(err)
	}
	// An explicit opt-out applies to this guard alone. It never removes the enrolled factor.
	pair := client.PostJSON("/limited/auth/login", creds()).AssertOK().JSON[TokenPair]()
	if pair.AccessToken == "" {
		t.Fatal("explicit opt-out still challenged")
	}
	client.WithToken(pair.AccessToken).PostJSON("/limited/auth/confirm-password", creds()).AssertOK()
	client.PostJSON("/limited/auth/two-factor-challenge", object{}).AssertStatus(404)
	got := client.PostJSON("/staff/auth/login", creds()).AssertOK().JSON[object]()
	if got["two_factor"] != true || got["access_token"] != nil {
		t.Fatal("unset guard did not inherit 2FA")
	}
	proof := object{"challenge_token": got["challenge_token"], "recovery_code": factor.RecoveryCodes[0]}
	client.PostJSON("/auth/two-factor-challenge", proof).AssertStatus(422)
	client.PostJSON("/staff/auth/two-factor-challenge", proof).AssertOK()
	if client.PostJSON("/auth/login", creds()).AssertOK().JSON[object]()["two_factor"] != true {
		t.Fatal("primary guard lost 2FA")
	}
}

func TestGuardKeyInheritance(t *testing.T) {
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	primary := testConfig()
	primary.SigningKey, primary.KeyID = key(), "current"
	primary.Previous = map[string]any{"old": &key().PublicKey}
	primary.Users = SubjectUsers{Generate: func() string { return "member-id" }}
	staff := Config{Guard: "staff", Path: "staff/auth", Audience: "staff", PasswordCost: 4}
	separate := Config{Guard: "admin", Path: "admin/auth", Audience: "admin", SigningKey: key(), KeyID: "own", PasswordCost: 4}
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	client := laraveltest.New(t, laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: primary, Guards: []Config{staff, separate}}}}, laraveltest.RefreshDatabase)
	client.PostJSON("/auth/register", creds()).AssertOK()
	for _, tc := range []struct {
		name string
		kids []string
	}{{"staff", []string{"current", "old"}}, {"admin", []string{"own"}}} {
		prefix := "/" + tc.name + "/auth"
		keys := client.GetJSON(prefix + "/jwks").AssertOK().JSON[struct {
			Keys []struct {
				Kid string `json:"kid"`
			} `json:"keys"`
		}]()
		var kids []string
		for _, k := range keys.Keys {
			kids = append(kids, k.Kid)
		}
		slices.Sort(kids)
		if !slices.Equal(kids, tc.kids) {
			t.Fatalf("%s published keys %v", tc.name, kids)
		}
		pair := client.PostJSON(prefix+"/login", creds()).AssertOK().JSON[TokenPair]()
		ctx := client.Context()
		s, err := Guard(ctx, tc.name)
		if err != nil {
			t.Fatal(err)
		}
		p, err := s.ClaimSession(ctx, pair.AccessToken)
		if err != nil || p == nil || p.AuthIdentifier() != "member-id" {
			t.Fatal(tc.name, "guard could not claim inherited identity", err)
		}
		client.WithToken(pair.AccessToken).PostJSON("/auth/session/claim", object{}).AssertStatus(401)
	}
}

// An unset flag keeps existing factors usable but never enables enrollment.
func TestUnsetTwoFactor(t *testing.T) {
	f := setup(t, func(c *Config) { c.TwoFactor = true })
	ctx := t.Context()
	token, _ := f.register(t)
	factor, err := f.EnableTwoFactor(ctx, "1")
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse(factor.URI)
	if err != nil {
		t.Fatal(err)
	}
	seed := uri.Query().Get("secret")
	code, err := totp.GenerateCode(seed, f.nowAt)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.ConfirmTwoFactor(ctx, "1", "caller", code); err != nil {
		t.Fatal(err)
	}
	cfg := f.cfg
	cfg.TwoFactor = false
	for _, withKey := range []bool{true, false} {
		if !withKey {
			cfg.EncryptionKey = nil
		}
		s, err := NewWithDatabase(f.db, cfg)
		if err != nil {
			t.Fatal(err)
		}
		client := serveFixture(t, s)
		client.nowAt = f.nowAt.Add(30 * time.Second)
		client.call(t, 404, "POST", "/auth/two-factor", nil, token, "")
		client.call(t, 404, "GET", "/auth/two-factor/recovery-codes", nil, token, "")
		pending := client.call(t, 200, "POST", "/auth/login", creds(), "", "")
		if pending["two_factor"] != true || pending["access_token"] != nil {
			t.Fatal("missing challenge")
		}
		next, err := totp.GenerateCode(seed, client.nowAt)
		if err != nil {
			t.Fatal(err)
		}
		body := object{"challenge_token": pending["challenge_token"], "code": next}
		if !withKey {
			client.call(t, 422, "POST", "/auth/two-factor-challenge", body, "", "")
			body = object{"challenge_token": pending["challenge_token"], "recovery_code": factor.RecoveryCodes[0]}
		}
		if client.call(t, 200, "POST", "/auth/two-factor-challenge", body, "", "")["access_token"] == nil {
			t.Fatal("challenge failed")
		}
	}
}

func TestGuardRouteIsolation(t *testing.T) {
	for _, tc := range []struct {
		primary, other, path string
		overlap              bool
	}{
		{"", "admin.example.com", "/auth/", true},
		{"example.com", "", "/auth/", true},
		{"example.com", "EXAMPLE.com", "/auth/", true},
		{"app.example.com", "admin.example.com", "/auth/", false},
		{"", "", "", true},
		{"app.example.com", "admin.example.com", "", false},
	} {
		cfg := laraveltest.Config()
		cfg.Database.URL = "sqlite::memory:"
		main := testConfig()
		main.Domain = tc.primary
		extra := Config{Guard: "admin", Audience: "admin", Path: tc.path, Domain: tc.other, PasswordCost: 4}
		app, err := laravel.New(laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: main, Guards: []Config{extra}}}})
		if app != nil {
			app.Close()
		}
		if tc.overlap {
			if err == nil || !strings.Contains(err.Error(), "overlapping routes") {
				t.Fatal(tc, "ambiguous mount accepted", err)
			}
		} else if err != nil {
			t.Fatal(tc, "distinct hosts blocked", err)
		}
	}
}

func TestGuardContext(t *testing.T) {
	primary, staff := testConfig(), testConfig()
	primary.Guard = "members"
	staff.Path = "staff/auth"
	staff.Guard, staff.Audience = "staff", "staff"
	staff.Responses.Login = func(r *web.Request, pair TokenPair) *web.Response {
		return web.JSON(pair).WithHeader("X-Guard", From(r).GuardName())
	}
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	client := laraveltest.New(t, laravel.Options{
		Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: primary, Guards: []Config{staff}}},
		Routes: laravel.Routes{API: func(r *routing.Router, _ *config.Config) {
			current := func(r *web.Request) *web.Response {
				return web.JSON([]string{From(r).GuardName(), r.User[Principal]().Guard})
			}
			r.Middleware(UseGuard("staff"), auth.Via(Authenticate)).Get("/staff", current)
			r.Middleware(auth.Via(Authenticate)).Get("/members", current)
			r.Get("/protected", func(r *web.Request) *web.Response {
				s, err := Guard(r, "staff")
				if err != nil {
					return web.Fail(err)
				}
				return s.Protect(func(r *web.Request, _ Principal) *web.Response { return current(r) })(r)
			})
		}},
	}, laraveltest.RefreshDatabase)
	parent := client.Context()
	child, err := WithGuard(parent, "staff")
	if err != nil {
		t.Fatal(err)
	}
	reset, err := WithGuard(child, "")
	if err != nil || From(parent).GuardName() != "members" || From(child).GuardName() != "staff" || From(reset).GuardName() != "members" {
		t.Fatal("guard scope escaped its context", err)
	}
	if _, err := WithGuard(child, "unknown"); err == nil {
		t.Fatal("unknown guard inherited a server")
	}
	member := client.PostJSON("/auth/register", creds()).AssertOK().JSON[TokenPair]()
	login := client.PostJSON("/staff/auth/login", creds()).AssertOK()
	if login.Header.Get("X-Guard") != "staff" {
		t.Fatal("login rendered with the wrong guard")
	}
	admin := login.JSON[TokenPair]()
	for _, path := range []string{"/api/staff", "/api/protected"} {
		client.WithToken(member.AccessToken).GetJSON(path).AssertStatus(401)
		if !slices.Equal(client.WithToken(admin.AccessToken).GetJSON(path).AssertOK().JSON[[]string](), []string{"staff", "staff"}) {
			t.Fatal("wrong downstream guard", path)
		}
	}
	client.WithToken(admin.AccessToken).GetJSON("/api/members").AssertStatus(401)
	if !slices.Equal(client.WithToken(member.AccessToken).GetJSON("/api/members").AssertOK().JSON[[]string](), []string{"members", "members"}) {
		t.Fatal("guard leaked between requests")
	}
}

func TestGuardVerificationAndWindows(t *testing.T) {
	primary := testConfig()
	primary.EmailVerification, primary.BlockUnverified = true, true
	primary.AuthURL, primary.URLKey = "https://example.test/auth", secret()
	primary.Notify = func(context.Context, string, string, string) error { return nil }
	primary.AccessTTL, primary.ClaimSeconds = 900, 1
	primary.LoginTimebox, primary.NoLoginTimebox = 0, true
	primary.NoGrace, primary.ZeroMFAMaxAge, primary.ExactOTP = true, true, true
	primary.Limits = map[string]RateLimit{"login": {Attempts: 12, DecaySeconds: 42}}
	primary.LockoutAttempts, primary.ReleaseAfter = 3, 300
	primary.DisableAuthGates, primary.DisableLogoutAll, primary.Abilities = true, true, true
	staff := Config{Guard: "staff", Audience: "staff", Path: "staff/auth", AccessTTL: 30, NoLeeway: true}
	other := Config{
		Guard: "other", Audience: "other", Path: "other/auth", AllowUnverified: true,
		NoClaimDeadline: true, DisableLockout: true, NoLockoutRelease: true,
		EnableAuthGates: true, EnableLogoutAll: true, DisableAbilities: true,
		LoginTimebox: time.Millisecond, Grace: 2, MFAMaxAge: 200, OTPWindow: 2,
		Limits: map[string]RateLimit{"login": {Attempts: 4}},
	}
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	client := laraveltest.New(t, laravel.Options{
		Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: primary, Guards: []Config{staff, other}}},
	}, laraveltest.RefreshDatabase)
	clear(primary.Limits)
	clear(other.Limits)
	resolved := func(name string) Config {
		t.Helper()
		s, err := Guard(client.Context(), name)
		if err != nil {
			t.Fatal(err)
		}
		return s.cfg
	}
	a, b := resolved("staff"), resolved("other")
	if resolved("api").ClaimSeconds != 905 || a.ClaimSeconds != 60 || b.ClaimSeconds != 0 {
		t.Fatal("claim window clamped before guard overrides")
	}
	if a.LockoutAttempts != 3 || a.ReleaseAfter != 300 || a.LoginTimebox != 0 || a.Grace != 0 || a.MFAMaxAge != 0 || a.OTPWindow != 0 || !a.DisableAuthGates || !a.DisableLogoutAll || !a.Abilities {
		t.Fatal("missing inherited guard policy")
	}
	if b.LockoutAttempts != 0 || b.ReleaseAfter != 0 || b.LoginTimebox != time.Millisecond || b.Grace != 2 || b.MFAMaxAge != 200 || b.OTPWindow != 1 || b.DisableAuthGates || b.DisableLogoutAll || b.Abilities {
		t.Fatal("guard overrides ignored")
	}
	if a.Limits["login"] != (RateLimit{12, 42}) || b.Limits["login"] != (RateLimit{4, 42}) {
		t.Fatal("guard rate limits aliased or incompletely merged")
	}
	client.PostJSON("/auth/register", creds()).AssertStatus(201)
	client.PostJSON("/staff/auth/login", creds()).AssertStatus(403)
	client.PostJSON("/other/auth/login", creds()).AssertOK()
	client.PostJSON("/auth/login", creds()).AssertStatus(403)
}
