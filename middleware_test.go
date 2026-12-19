//go:build integration

package lukk

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func TestGuardAbilityMiddleware(t *testing.T) {
	var denied []Event
	primary := testConfig()
	primary.DisableAuthGates = true
	primary.DisableLogoutAll = true
	extras := []Config{
		{Guard: "admin", Audience: "staff", Path: "staff/auth", EnableAuthGates: true, EnableLogoutAll: true},
		{Guard: "other", Audience: "other", Path: "other/auth"},
	}
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	client := laraveltest.New(t, laravel.Options{
		Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: primary, Guards: extras}},
		Listeners: []laravel.Listener{laravel.Listen(func(_ context.Context, e Event) error {
			if e.Kind == TokenAbilityDenied {
				denied = append(denied, e)
			}
			return nil
		})},
		Routes: laravel.Routes{API: func(r *routing.Router, _ *config.Config) {
			ok := func(*web.Request) *web.Response { return web.NoContent() }
			for _, name := range []string{"admin", "other"} {
				group := r.Prefix("/"+name).Middleware(UseGuard(name), auth.Via(Authenticate))
				group.Middleware(RequirePinnedAbility("read, 0", "read")).Get("/pinned", ok)
				group.Middleware(RequirePinnedAbility(AlwaysGate, AbilityAccountDelete)).Get("/erase", ok)
				group.Middleware(RequireAbilities("read,0")).Get("/all", ok)
			}
		}},
	}, laraveltest.RefreshDatabase)
	client.PostJSON("/auth/register", creds()).AssertOK()
	mint := func(guard string, grants []string) string {
		t.Helper()
		s, err := Guard(client.Context(), guard)
		if err != nil {
			t.Fatal(err)
		}
		pair, err := s.StartSession(client.Context(), 1, grants)
		if err != nil {
			t.Fatal(err)
		}
		return pair.AccessToken
	}
	client.GetJSON("/api/admin/pinned").AssertStatus(401)
	client.WithToken(mint("admin", nil)).GetJSON("/api/admin/pinned").AssertNoContent()
	client.WithToken(mint("admin", []string{"0"})).GetJSON("/api/admin/pinned").AssertNoContent()
	admin := mint("admin", []string{"read"})
	client.WithToken(admin).GetJSON("/api/admin/all").AssertStatus(403).AssertHeader("WWW-Authenticate", `Bearer error="insufficient_scope", error_description="The token lacks the required ability.", scope="read 0"`)
	client.WithToken(admin).DeleteJSON("/staff/auth/sessions", nil).AssertStatus(403).AssertHeader("WWW-Authenticate", `Bearer error="insufficient_scope", error_description="This token may not perform account-security operations.", scope="lukk.sessions"`)
	client.WithToken(mint("admin", []string{})).GetJSON("/api/admin/pinned").AssertStatus(403)
	other := mint("other", []string{})
	client.WithToken(other).DeleteJSON("/other/auth/sessions", nil).AssertStatus(404)
	client.WithToken(other).GetJSON("/api/other/pinned").AssertNoContent()
	client.WithToken(other).GetJSON("/api/other/erase").AssertStatus(403)
	if len(denied) != 4 {
		t.Fatalf("expected 4 denials, got %d", len(denied))
	}
	for i, required := range [][]string{{"read", "0"}, {AbilitySessions}, {"read", "0"}, {AbilityAccountDelete}} {
		e := denied[i]
		if !slices.Equal(e.Required, required) || e.RequiresAll != (i == 0) || e.FamilyID == "" || (e.Guard == "other") != (i == 3) {
			t.Fatalf("incorrect denial %d: %v, %v, %v", i, e.Guard, e.Required, e.RequiresAll)
		}
	}
}

func TestVerifiedClaimsOnPrincipal(t *testing.T) {
	primary := testConfig()
	primary.Hooks.TokenClaimsUsing = func(context.Context, TokenContext) (map[string]any, error) {
		return object{"scope": "read", "tenant": "company", "pin": true}, nil
	}
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	client := laraveltest.New(t, laravel.Options{
		Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: primary}},
		Routes: laravel.Routes{API: func(r *routing.Router, _ *config.Config) {
			r.Middleware(auth.Via(Authenticate), RequireAbility("read")).Get("/claims", func(req *web.Request) *web.Response {
				p := req.User[Principal]()
				c := p.VerifiedClaims()
				if c == nil || c.Pinned || c.Family != p.FamilyID || c.Subject != p.AuthIdentifier() || len(c.Extra) != 1 || string(c.Extra["tenant"]) != `"company"` {
					t.Error("missing or incorrect verified claims")
					return web.NoContent()
				}
				c.Extra["tenant"][0] = 'x'
				c.Audience[0] = "changed"
				c.ExpiresAt.Time = time.Time{}
				original := p.VerifiedClaims()
				if string(original.Extra["tenant"]) != `"company"` || original.Audience[0] != "public" || original.ExpiresAt.IsZero() {
					t.Error("verified claims mutated through a shared reference")
				}
				data, err := json.Marshal(p)
				if err != nil || strings.Contains(string(data), "company") {
					t.Error("custom claims leaked to principal JSON", err)
				}
				return web.NoContent()
			})
		}},
	}, laraveltest.RefreshDatabase)
	raw := client.PostJSON("/auth/register", creds()).AssertOK().JSON[TokenPair]().AccessToken
	client.WithToken(raw).GetJSON("/api/claims").AssertNoContent()
	if (Principal{}).VerifiedClaims() != nil {
		t.Fatal("unauthenticated principal had bearer claims")
	}
}

func TestApplicationScopePrecedence(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		f := setup(t, func(c *Config) {
			c.Abilities = enabled
			c.Hooks.TokenClaimsUsing = func(context.Context, TokenContext) (map[string]any, error) {
				return object{"scope": "hook", "pin": true}, nil
			}
		})
		f.register(t)
		for _, grant := range [][]string{nil, {}, {"pinned"}} {
			pair, err := f.StartSessionWith(t.Context(), 1, SessionOptions{Abilities: grant, Claims: object{"scope": "first"}})
			if err != nil {
				t.Fatal(err)
			}
			next, err := f.RotateRefreshToken(t.Context(), pair.RefreshToken)
			if err != nil {
				t.Fatal(err)
			}
			initial, refreshed := "first", "hook"
			if enabled || grant != nil {
				initial, refreshed = strings.Join(grant, " "), strings.Join(grant, " ")
			}
			first, second := f.verify(pair.AccessToken), f.verify(next.AccessToken)
			if first == nil || second == nil || first.Scope != initial || second.Scope != refreshed || first.Pinned != (grant != nil) || second.Pinned != (grant != nil) {
				t.Fatalf("incorrect reserved scope or pin, abilities enabled %v, grant %#v", enabled, grant)
			}
		}
	}
}
