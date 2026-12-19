//go:build integration

package lukk

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stsepelin/lukk-go/models"
	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func TestGuardConfigurationConflicts(t *testing.T) {
	for _, tc := range []struct {
		name    string
		guard   Config
		message string
	}{
		{"unnamed", Config{}, "requires a name"},
		{"bad policy", Config{Guard: "admin", Audience: "admin", PasswordCost: 2}, "invalid lifetime"},
		{"duplicate", Config{Guard: "api", Audience: "admin"}, "duplicate guard"},
		{"audience", Config{Guard: "admin", Path: "other", Audience: "public"}, "distinct audiences"},
		{"cookie", Config{Guard: "admin", Path: "other", Audience: "admin", CookieMode: true, CookieName: "__Host-refresh"}, "duplicate refresh cookie"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testConfig()
			c.CookieMode = true
			c.CookieName = "__Host-refresh-admin"
			cfg := laraveltest.Config()
			cfg.Database.URL = "sqlite::memory:"
			app, err := laravel.New(laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: c, Guards: []Config{tc.guard}}}})
			if app != nil {
				app.Close()
			}
			if err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatal("guard settings", err)
			}
		})
	}
}

func TestMiddlewareMissingAndMismatchedIdentity(t *testing.T) {
	f, fault := faultFixture(t, nil)
	token, _ := f.register(t)
	p, err := f.ClaimSession(t.Context(), token)
	if err != nil {
		t.Fatal(err)
	}
	handler := func(*web.Request) *web.Response { return web.NoContent() }
	router := routing.New()
	guest := web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		return next(r.WithContext(auth.WithUser[Principal](r, nil)))
	})
	router.Middleware(guest, RequireAbility("read")).Get("/read", handler)
	router.Middleware(guest, RequireVerifiedEmail()).Get("/verified", handler)
	router.Middleware(guest, RequireConfirmation()).Get("/proof", handler)
	router.Get("/wrong", func(r *web.Request) *web.Response {
		other := *p
		other.Guard = "other"
		return RequireConfirmation().Handle(ActingAs(r, other), handler)
	})
	router.Get("/valid", func(r *web.Request) *web.Response {
		return RequireVerifiedEmail().Handle(ActingAs(r, Principal{Verified: true}), handler)
	})
	router.Get("/unavailable", func(r *web.Request) *web.Response { return RequireConfirmation().Handle(ActingAs(r, *p), handler) })
	h, err := router.Handler()
	if err != nil {
		t.Fatal(err)
	}
	f.h = &web.Kernel{Handler: h}
	for _, path := range []string{"/read", "/verified", "/proof", "/wrong"} {
		f.call(t, 401, "GET", path, nil, "", "")
	}
	f.call(t, 204, "GET", "/valid", nil, "", "")
	fault.remaining = 1
	if r := f.send("GET", "/unavailable", nil, "", ""); r.Code != 500 {
		t.Fatal("storage failure", r.Code)
	}
	if (Principal{ID: 7}).AuthIdentifier() != "7" {
		t.Fatal("incorrect fallback subject")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("accepted empty ability requirement")
		}
	}()
	RequireAbility(" , ")
}

func TestListenerFailureBoundaries(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	c := testConfig()
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	failure := errors.New("listener failed")
	client := laraveltest.New(t, laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: c}},
		Listeners: []laravel.Listener{
			laravel.Listen(func(context.Context, auth.Registered[Principal]) error { return failure }),
			laravel.Listen(func(context.Context, Event) error { return failure }),
		},
		Routes: laravel.Routes{API: func(r *routing.Router, _ *config.Config) {
			r.Middleware(UseGuard("missing")).Get("/bad", func(*web.Request) *web.Response { return web.NoContent() })
		}}})
	if err := MigrateDatabase(client.Context(), From(client.Context()).db); err != nil {
		t.Fatal(err)
	}
	client.GetJSON("/api/bad").AssertStatus(500)
	pair := client.PostJSON("/auth/register", creds()).AssertOK().JSON[TokenPair]()
	ctx := client.Context()
	if IsMultiGuard(ctx) {
		t.Fatal("one configured guard reported as multiple")
	}
	s := From(ctx)
	logs.Reset()
	s.dispatchAuth(ctx, auth.Registered[Principal]{})
	q := request{Server: s, events: []Event{{Kind: AccountLocked}}}
	q.flush(ctx)
	for _, msg := range []string{"Laravel authentication listener failed", "Lukk event listener failed"} {
		if !strings.Contains(logs.String(), msg) {
			t.Errorf("missing listener diagnostic %q", msg)
		}
	}
	if err := s.DeleteAccount(ctx, "1"); !errors.Is(err, failure) {
		t.Fatal("before-delete listener failure lost", err)
	}
	if claims, err := s.Verify(ctx, pair.AccessToken); err != nil || claims != nil {
		t.Fatal("failed deletion restored revoked access", err)
	}
	if _, err := s.RotateRefreshToken(ctx, pair.RefreshToken); !errors.Is(err, ErrInvalidRefreshToken) {
		t.Fatal("failed deletion restored refresh", err)
	}
	if _, err := s.cfg.Users.FindByID(s.db.Context(ctx), 1); err != nil {
		t.Fatal("failed deletion lost user", err)
	}
}

func TestGuardlessAndForeignMiddleware(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	router := routing.New()
	ok := func(*web.Request) *web.Response { return web.NoContent() }
	router.Middleware(RecordToken(), RequireAbility("read")).Get("/bare", ok)
	foreign := web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		return next(r.WithContext(auth.WithUser(r, &models.User{ID: 1})))
	})
	router.Middleware(foreign, RecordToken(), RequireAbility("read")).Get("/foreign", ok)
	router.Middleware(foreign, RequireConfirmation()).Get("/proof", ok)
	router.Middleware(RequireVerifiedEmail()).Get("/email", ok)
	h, err := router.Handler()
	if err != nil {
		t.Fatal(err)
	}
	f.h = &web.Kernel{Handler: h}
	for _, path := range []string{"/bare", "/proof", "/email"} {
		f.call(t, 401, "GET", path, nil, "", "")
	}
	res := f.call(t, 403, "GET", "/foreign", nil, "", "")
	if res["message"] != "This action requires a token with the ability to perform it." {
		t.Fatal(res)
	}
}

func TestGatesUseOriginalBearerGrant(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	f.register(t)
	pair, err := f.StartSession(t.Context(), 1, []string{"read"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := f.ClaimSession(t.Context(), pair.AccessToken)
	if err != nil || p == nil {
		t.Fatal(err)
	}
	fid := p.FamilyID
	p.Abilities[0] = "*"
	p.Pinned = false
	p.FamilyID = "edited"
	if p.Can("write") || !p.CanAll("read") {
		t.Fatal("used editable grant")
	}
	var denied []Event
	f.cfg.Hooks.OnEvent = func(_ context.Context, e Event) {
		if e.Kind == TokenAbilityDenied {
			denied = append(denied, e)
		}
	}
	router := routing.New()
	ok := func(*web.Request) *web.Response { return web.NoContent() }
	as := web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response { return next(ActingAs(r, *p)) })
	router.Middleware(as, RequirePinnedAbility("write")).Get("/write", ok)
	router.Middleware(as, RequireAbility("read")).Get("/read", ok)
	router.Middleware(as, RequireConfirmation()).Get("/proof", ok)
	h, err := router.Handler()
	if err != nil {
		t.Fatal(err)
	}
	f.h = &web.Kernel{Handler: h}
	f.call(t, 403, "GET", "/write", nil, "", "")
	if len(denied) != 1 || denied[0].FamilyID != fid {
		t.Fatal("edited denial identity")
	}
	f.call(t, 204, "GET", "/read", nil, "", "")
	p.ID++
	if p.Can("read") || p.Resource().Abilities != nil {
		t.Fatal("grant crossed local account")
	}
	f.call(t, 403, "GET", "/read", nil, "", "")
	f.call(t, 401, "GET", "/proof", nil, "", "")
}

func TestPinnedCredentialChangesRequireBoundProof(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { keyConfig(c); c.TwoFactor = true })
	access, _ := f.register(t)
	proof, err := f.ConfirmPassword(t.Context(), "client", access, "password")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := f.StartSession(t.Context(), 1, []string{})
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range []struct{ method, path string }{
		{"POST", "two-factor"}, {"DELETE", "two-factor"}, {"POST", "two-factor/confirm"}, {"POST", "two-factor/recovery-codes"},
		{"POST", "passkeys/registration-options"}, {"POST", "passkeys"}, {"DELETE", "passkeys/key"},
	} {
		path := "/auth/" + route.path
		f.call(t, 423, route.method, path, object{}, pair.AccessToken, "")
		res := f.call(t, 423, route.method, path, object{}, pair.AccessToken, proof)
		if res["reason"] != "confirmation_session_mismatch" {
			t.Fatal(path, res)
		}
	}
	for _, path := range []string{"/auth/passkeys", "/auth/two-factor/recovery-codes"} {
		f.call(t, 403, "GET", path, nil, pair.AccessToken, "")
	}
	f.call(t, 403, "POST", "/auth/confirm-password", creds(), pair.AccessToken, "")
}

func TestAssumedAndVerifiedPrincipalReplacement(t *testing.T) {
	t.Parallel()
	req := web.NewRequest(httptest.NewRequest("GET", "/", nil))
	assumed := ActingAs(req, Principal{ID: 1})
	res := RequireVerifiedEmail().Handle(assumed, func(*web.Request) *web.Response { return web.NoContent() })
	if res.Status != 409 {
		t.Fatal("unverified principal allowed", res.Status)
	}
	next := ActingAs(assumed, Principal{ID: 2})
	if p := requestPrincipal(next); p == nil || p.ID != 2 {
		t.Fatal("assumed principal not replaced")
	}
	verified := req.WithContext(auth.WithUser(req, &Principal{ID: 3, verifiedClaims: &claims{}}))
	if ActingAs(verified, Principal{ID: 2}) != verified {
		t.Fatal("verified bearer displaced")
	}
}

func TestPublicBearerAndEmailResponseSelection(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	req := web.NewRequest(httptest.NewRequest("POST", "/auth/login", nil))
	req.Header.Set("Authorization", "Bearer unrelated")
	res := f.handle(public, false, "login", func(*request) (*web.Response, error) { return unauthenticated(), nil })(req)
	if res.Status != 401 || res.Header.Get("WWW-Authenticate") != "Bearer" {
		t.Fatal("unrelated bearer rejected", res.Status, res.Header)
	}
	calls := 0
	f.cfg.Responses.EmailVerification = func(*web.Request) *web.Response { calls++; return web.NoContent() }
	q := request{Server: f.Server, r: req}
	q.finishResponse("email", web.NoContent())
	req.Method = "GET"
	q.finishResponse("other", web.NoContent())
	if calls != 0 {
		t.Fatal("wrong verification operation")
	}
	q.finishResponse("email", web.NoContent())
	if calls != 1 {
		t.Fatal("verification response skipped")
	}
}
