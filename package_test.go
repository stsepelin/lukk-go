//go:build integration

package lukk

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stsepelin/lukk-go/models"
	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/urls"
	"go.laravel.com/web"
)

func testConfig() Config {
	return Config{Issuer: "test", Audience: "public", SigningKey: []byte(secret()), PasswordCost: 4, Registration: true, LoginTimebox: time.Millisecond, ResetTimebox: time.Millisecond}
}
func TestLaravelPackage(t *testing.T) {
	c := testConfig()
	c.LockoutAttempts = 1
	admin := c
	admin.Path = "admin/auth"
	admin.Guard = "admin"
	admin.Audience = "staff"
	var seen []EventKind
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	client := laraveltest.New(t, laravel.Options{Config: cfg,
		Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: c, Guards: []Config{admin}}},
		Listeners: []laravel.Listener{laravel.Listen(func(ctx context.Context, e Event) error { seen = append(seen, e.Kind); return nil })},
		Routes: laravel.Routes{API: func(r *routing.Router, _ *config.Config) {
			ok := func(*web.Request) *web.Response { return web.NoContent() }
			r.Middleware(auth.Via(Authenticate), RequireAbility("account, orders.read")).Get("/any", ok)
			r.Middleware(auth.Via(Authenticate), RequireVerifiedEmail()).Get("/verified", ok)
			r.Middleware(auth.Via(Authenticate), RequireConfirmation()).Get("/sensitive", ok)
			r.Middleware(auth.Via(Authenticate), RequireAbilities("orders.read")).Get("/orders", func(r *web.Request) *web.Response {
				return web.JSON(r.User[Principal]().AuthIdentifier())
			})
		}},
	}, laraveltest.RefreshDatabase)
	ctx := client.Context()
	adminCtx, err := WithGuard(ctx, "admin")
	if err != nil || DefaultGuard(adminCtx) != From(ctx).GuardName() || From(adminCtx).GuardName() != "admin" || !IsMultiGuard(ctx) {
		t.Fatal("wrong default or request guard", err)
	}
	if _, err := Guard(ctx, "missing"); err == nil {
		t.Fatal("unknown guard resolved")
	}
	client.PostJSON("/admin/auth/register", creds()).AssertStatus(404)
	pair := client.PostJSON("/auth/register", creds()).AssertOK().JSON[TokenPair]()
	staff := client.PostJSON("/admin/auth/login", creds()).AssertOK().JSON[TokenPair]()
	client.WithToken(staff.AccessToken).PostJSON("/auth/session/claim", object{}).AssertStatus(401)
	client.WithToken(pair.AccessToken).PostJSON("/admin/auth/session/claim", object{}).AssertStatus(401)
	client.PostJSON("/auth/refresh", object{"refresh_token": staff.RefreshToken}).AssertStatus(401)
	client.PostJSON("/admin/auth/logout", object{"refresh_token": pair.RefreshToken}).AssertStatus(204)
	client.PostJSON("/auth/refresh", object{"refresh_token": pair.RefreshToken}).AssertOK()
	client.PostJSON("/admin/auth/refresh", object{"refresh_token": staff.RefreshToken}).AssertOK()
	client.WithToken(staff.AccessToken).DeleteJSON("/admin/auth/sessions", nil).AssertStatus(204)
	client.WithToken(pair.AccessToken).PostJSON("/auth/session/claim", object{}).AssertStatus(204)
	client.WithToken(pair.AccessToken).GetJSON("/api/orders").AssertStatus(403)
	s := From(ctx)
	p, err := s.StartSession(ctx, 1, []string{"orders.*"})
	if err != nil {
		t.Fatal(err)
	}
	client.WithToken(p.AccessToken).GetJSON("/api/orders").AssertOK()
	client.WithToken(p.AccessToken).GetJSON("/api/any").AssertStatus(204)
	client.WithToken(pair.AccessToken).GetJSON("/api/any").AssertStatus(403)
	client.WithToken(pair.AccessToken).GetJSON("/api/verified").AssertStatus(409)
	client.WithToken(pair.AccessToken).GetJSON("/api/sensitive").AssertStatus(423)
	proof := client.WithToken(pair.AccessToken).PostJSON("/auth/confirm-password", creds()).AssertOK().JSON[object]()["confirmation_token"].(string)
	client.WithToken(pair.AccessToken).WithHeader("X-Lukk-Confirmation", proof).GetJSON("/api/sensitive").AssertStatus(204)
	client.WithToken(p.AccessToken).WithHeader("X-Lukk-Confirmation", proof).GetJSON("/api/sensitive").AssertStatus(423)
	client.WithToken(p.AccessToken).DeleteJSON("/auth/sessions", nil).AssertStatus(403)
	wrong := creds()
	wrong["password"] = "wrong"
	client.PostJSON("/auth/login", wrong).AssertStatus(422)
	client.PostJSON("/auth/login", creds()).AssertStatus(423)
	client.PostJSON("/admin/auth/login", creds()).AssertOK()
	client.Command("lukk:release user@example.com").AssertSuccessful()
	client.PostJSON("/auth/login", creds()).AssertOK()
	client.Command("lukk:release user@example.com --purpose=bad").AssertFailed()
	client.Command("lukk:prune").AssertSuccessful()
	client.Command("lukk:secret --show").AssertSuccessful()
	client.Command("lukk:keygen --algorithm=ES256").AssertSuccessful().AssertOutputContains("PUBLIC KEY")
	client.Command("lukk:keygen --algorithm=invalid").AssertFailed()
	if !slices.Contains(seen, AccountLocked) || !slices.Contains(seen, AccountReleased) || !slices.Contains(seen, TokenAbilityDenied) {
		t.Fatalf("events %v", seen)
	}
}

func TestExtensionHooksAndRevocation(t *testing.T) {
	var calls int
	var fail bool
	f := setup(t, func(c *Config) {
		c.LoginTimebox = time.Millisecond
		c.Hooks = Hooks{
			RegisterValidation: func(_ context.Context, input object) map[string]string {
				if input["tenant"] != "example" {
					return map[string]string{"tenant": "Required"}
				}
				return nil
			},
			RegisterUsing: func(ctx context.Context, u *models.User, input object) error {
				u.Name = "Custom"
				return model.Create(ctx, u)
			},
			AuthenticateUsing: func(_ context.Context, name, password string) (int64, error) {
				if name == "alias" && password == "external" {
					return 1, nil
				}
				return 0, nil
			},
			AbilitiesUsing: func(ctx context.Context, input TokenContext) ([]string, error) {
				if input.Guard != "api" || input.UserID != 1 || input.FamilyID == "" {
					t.Fatal("incorrect token context")
				}
				calls++
				if fail {
					return nil, errors.New("temporary error")
				}
				return []string{"orders.read"}, nil
			},
			TokenClaimsUsing: func(ctx context.Context, input TokenContext) (object, error) {
				return object{"tenant": "example", "sub": "2", "SCOPE": "*", "fid": "other", "pin": true}, nil
			},
		}
	})
	data := creds()
	f.call(t, 422, "POST", "/auth/register", data, "", "")
	data["tenant"] = "example"
	pair := f.call(t, 200, "POST", "/auth/register", data, "", "")
	access := pair["access_token"].(string)
	raw := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(access, raw); err != nil {
		t.Fatal(err)
	}
	if raw["tenant"] != "example" || raw["sub"] != "1" || raw["scope"] != "orders.read" || raw["fid"] == "other" || raw["pin"] != nil {
		t.Fatal("unsafe custom claims")
	}
	user := f.call(t, 200, "GET", "/user", nil, access, "")["data"].(object)
	if user["name"] != "Custom" {
		t.Fatal(user)
	}
	f.call(t, 422, "POST", "/auth/login", creds(), "", "")
	f.call(t, 200, "POST", "/auth/login", object{"email": "alias", "password": "external"}, "", "")
	if err := f.RevokeAccess(t.Context(), access); err != nil {
		t.Fatal(err)
	}
	f.call(t, 401, "GET", "/user", nil, access, "")
	fail = true
	body := object{"refresh_token": pair["refresh_token"]}
	f.call(t, 500, "POST", "/auth/refresh", body, "", "")
	fail = false
	f.call(t, 200, "POST", "/auth/refresh", body, "", "")
	pinned, err := f.StartSession(t.Context(), 1, []string{})
	if err != nil {
		t.Fatal(err)
	}
	f.call(t, 200, "POST", "/auth/refresh", object{"refresh_token": pinned.RefreshToken}, "", "")
	f.call(t, 401, "POST", "/auth/refresh", object{"refresh_token": "invalid"}, "", "")
	if calls != 4 {
		t.Fatalf("unexpected hook calls %d", calls)
	}
}
func TestGuardSettings(t *testing.T) {
	f := setup(t, func(c *Config) {
		c.DisableAccountDeletion = true
		c.DisableChangePassword = true
		c.DisableLogoutAll = true
		c.Limits = map[string]RateLimit{"register": {Attempts: 1, DecaySeconds: 7}}
	})
	a, _ := f.register(t)
	for _, path := range []string{"account", "sessions", "password", "account/export"} {
		method := http.MethodDelete
		if path == "password" {
			method = "POST"
		}
		if path == "account/export" {
			method = "GET"
		}
		f.call(t, 404, method, "/auth/"+path, nil, a, "")
	}
	res := f.send("POST", "/auth/register", creds(), "", "")
	if res.Code != 429 || res.Header().Get("Retry-After") != "7" {
		t.Fatal("custom limit ignored")
	}
	f.nowAt = f.nowAt.Add(7 * time.Second)
	f.call(t, 422, "POST", "/auth/register", creds(), "", "")
}
func TestSafeModelJSON(t *testing.T) {
	b, err := json.Marshal(models.User{Name: "Example", Password: []byte("secret"), TOTP: []byte("secret"), Handle: "secret", Scope: "secret"})
	if err != nil || strings.Contains(string(b), "secret") || strings.Contains(string(b), "c2VjcmV0") {
		t.Fatal("private fields exposed")
	}
}

func TestHostControllerHelpers(t *testing.T) {
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	client := laraveltest.New(t, laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: testConfig()}},
		Routes: laravel.Routes{API: func(r *routing.Router, _ *config.Config) {
			r.Middleware(auth.Via(Authenticate).Optional()).Get("/assume", func(req *web.Request) *web.Response {
				acting := ActingAs(req, Principal{ID: 99, Subject: "external", Guard: "api", Abilities: []string{"orders.read"}})
				p := auth.User[Principal](acting)
				if p == nil || !p.Can("orders.read") || p.AuthIdentifier() != "external" || p.AuthRememberToken() != "" || auth.User[Principal](req) != nil {
					return web.NoContent().WithStatus(403)
				}
				return web.NoContent()
			})
			r.Get("/refuse", func(req *web.Request) *web.Response {
				return web.Fail(&AuthError{Status: 429, Message: "Retry later.", RetryAfter: 9 * time.Second})
			})
		}}}, laraveltest.RefreshDatabase)
	client.GetJSON("/api/assume").AssertStatus(204)
	client.GetJSON("/api/refuse").AssertStatus(429).AssertHeader("Retry-After", "9").AssertHeader("Cache-Control", "no-store")
}

func TestGuardConnectionMaintenance(t *testing.T) {
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	cfg.Database.Connections = map[string]config.Connection{"staff": {URL: "sqlite::memory:"}}
	primary := testConfig()
	primary.LockoutAttempts = 1
	staff := Config{Guard: "staff", Audience: "staff", Connection: "staff", Path: "staff/auth"}
	client := laraveltest.New(t, laravel.Options{
		Config: cfg, Drivers: []db.Driver{sqlite.Driver},
		Packages: []laravel.Package{Package{Default: primary, Guards: []Config{staff}}},
	}, laraveltest.RefreshDatabase)
	ctx := client.Context()
	named := db.Connection(ctx, "staff")
	if err := MigrateDatabase(named, db.From(named)); err != nil {
		t.Fatal(err)
	}

	// The same account can exist independently on both connections.
	for _, c := range []context.Context{ctx, named} {
		server, err := NewWithDatabase(db.From(c), primary)
		if err != nil {
			t.Fatal(err)
		}
		serveFixture(t, server).register(t)
		if _, err := db.Exec(c, "UPDATE lukk_families SET expires=1"); err != nil {
			t.Fatal(err)
		}
	}
	wrong := creds()
	wrong["password"] = "no"
	for _, path := range []string{"/auth/login", "/staff/auth/login"} {
		client.PostJSON(path, wrong).AssertStatus(422)
		client.PostJSON(path, creds()).AssertStatus(423)
	}
	client.Command("lukk:release user@example.com --guard=staff").AssertSuccessful()
	client.PostJSON("/auth/login", creds()).AssertStatus(423)
	client.PostJSON("/staff/auth/login", creds()).AssertOK()
	client.Command("lukk:prune").AssertSuccessful().AssertOutputContains("Pruned 2 refresh token(s).")
	client.Command("lukk:prune").AssertSuccessful().AssertOutputContains("Pruned 0 refresh token(s).")
	for _, c := range []context.Context{ctx, named} {
		if n, err := db.SelectOne[int](c, "SELECT COUNT(*) FROM lukk_families WHERE expires=1"); err != nil || n != 0 {
			t.Fatal("expired family remained", err)
		}
	}
}

func TestUserResourceProjection(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t, nil)
	token, _ := f.register(t)
	p, err := f.ClaimSession(ctx, token)
	if err != nil || p == nil {
		t.Fatal(err)
	}
	if base := p.Resource(); base.Abilities != nil || base.TokenPinned != nil || base.EmailVerified == nil || *base.EmailVerified {
		t.Fatal("ordinary account received a grant")
	}
	pair, err := f.StartSession(ctx, p.ID, []string{"orders.read"})
	if err != nil {
		t.Fatal(err)
	}
	p, err = f.ClaimSession(ctx, pair.AccessToken)
	if err != nil || p == nil {
		t.Fatal(err)
	}
	base := p.Resource()
	if base.TokenPinned == nil || !*base.TokenPinned || !slices.Equal(base.Abilities, Abilities{"orders.read"}) {
		t.Fatal("missing grant")
	}
	base.Abilities[0] = "orders.write"
	if p.Can("orders.write") || !p.Resource().Abilities.Can("orders.read") {
		t.Fatal("projected grant aliases the principal")
	}
	p.Guard = "other"
	if p.Resource().Abilities != nil {
		t.Fatal("grant crossed guards")
	}
	p.Guard = f.GuardName()
	p.Subject = "someone-else"
	if p.Resource().TokenPinned != nil {
		t.Fatal("grant crossed subjects")
	}
}

func TestPackageAppliesHostAPIMiddleware(t *testing.T) {
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	c := testConfig()
	var link string
	c.EmailVerification, c.AuthURL, c.URLKey = true, "https://example.test/auth", secret()
	c.VerifiedURL = "https://example.test/welcome"
	c.Notify = func(_ context.Context, _, _, value string) error { link = value; return nil }
	client := laraveltest.New(t, laravel.Options{
		Config: cfg, Drivers: []db.Driver{sqlite.Driver},
		Packages: []laravel.Package{Package{Default: c, Guards: []Config{{Guard: "staff", Audience: "staff", Path: "staff/auth"}}}},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.API = append(m.API, web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
				if r.Header.Get("X-Browser") != "" && r.ExpectsJSON() {
					return web.NoContent().WithStatus(406)
				}
				if r.Header.Get("X-Blocked") != "" {
					return web.NoContent().WithStatus(451)
				}
				return next(r).WithHeader("X-API", "yes")
			}))
		},
		Routes: laravel.Routes{APIPrefix: "v2", Bare: func(r *routing.Router, _ *config.Config) {
			r.Get("/health", func(*web.Request) *web.Response { return web.NoContent() })
		}},
	}, laraveltest.RefreshDatabase)
	client.PostJSON("/auth/register", creds()).AssertOK().AssertHeader("X-API", "yes")
	if link == "" {
		t.Fatal("missing verification link")
	}
	named, err := urls.Route(client.Context(), "lukk.verification.verify", "id", "1", "hash", "abc")
	if err != nil || !strings.HasSuffix(named, "/auth/email/verify/1/abc") {
		t.Fatal("missing verification route", err)
	}
	path := strings.TrimPrefix(link, "https://example.test")
	client.WithHeader("X-Browser", "yes").WithHeader("Accept", "text/html").Get(path).AssertStatus(302).AssertHeader("Location", c.VerifiedURL+"?verified=1").AssertHeader("X-API", "yes")
	client.GetJSON(path).AssertStatus(204)
	blocked := client.WithHeader("X-Blocked", "1")
	blocked.PostJSON("/auth/login", creds()).AssertStatus(451)
	blocked.PostJSON("/staff/auth/login", creds()).AssertStatus(451)
	blocked.GetJSON(strings.TrimPrefix(link, "https://example.test")).AssertStatus(451)
	blocked.GetJSON("/health").AssertStatus(204)
}

func TestGuardConnectionValidation(t *testing.T) {
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	c := testConfig()
	c.Connection = "missing"
	for _, p := range []Package{
		{Default: c},
		{Default: testConfig(), Guards: []Config{{Guard: "staff", Path: "staff/auth", Audience: "staff", Connection: "missing"}}},
	} {
		app, err := laravel.New(laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{p}})
		if app != nil {
			app.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "unknown guard connection") {
			t.Fatal("invalid named connection accepted", err)
		}
	}
	if _, err := NewWithDatabase(setup(t, nil).db, c); err == nil || !strings.Contains(err.Error(), "named guard connections") {
		t.Fatal("standalone server ignored connection name", err)
	}
}

func TestGuardResolverInheritance(t *testing.T) {
	base := testConfig()
	base.Hooks.AbilitiesUsing = func(context.Context, TokenContext) ([]string, error) {
		return []string{"primary"}, nil
	}
	staff := Config{Guard: "staff", Audience: "staff", Path: "staff/auth"}
	staff.Hooks.TokenClaimsUsing = func(context.Context, TokenContext) (map[string]any, error) {
		return map[string]any{"scope": "legacy"}, nil
	}
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	client := laraveltest.New(t, laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: base, Guards: []Config{staff}}}}, laraveltest.RefreshDatabase)
	client.PostJSON("/auth/register", creds()).AssertOK()
	ctx := client.Context()
	child, err := Guard(ctx, "staff")
	if err != nil {
		t.Fatal(err)
	}
	if !child.UsesAbilities() || child.cfg.Hooks.AbilitiesUsing != nil {
		t.Fatal("child should inherit the feature, leaving the resolver local")
	}
	pair, err := child.StartSession(ctx, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := child.Verify(ctx, pair.AccessToken)
	if err != nil || claims == nil || claims.Scope != "" {
		t.Fatal("unexpected fallback grant", err)
	}
}

func TestRegistrationValidationUsesGuardConnection(t *testing.T) {
	f := setup(t, nil)
	unrelated := setup(t, nil)
	called := false
	f.cfg.Hooks.RegisterValidation = func(ctx context.Context, fields object) map[string]string {
		called = true
		if db.From(ctx).Pool() != f.db.Pool() {
			t.Fatal("wrong validation connection")
		}
		return map[string]string{"email": "refused"}
	}
	_, err := f.Register(unrelated.db.Context(t.Context()), "client", Registration{Email: "user@example.com"})
	requireRefusal(t, err, 422, "email")
	if !called {
		t.Fatal("missing validation")
	}
}
