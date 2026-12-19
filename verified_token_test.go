//go:build integration

package lukk

import (
	"encoding/json"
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

func TestVerifiedTokens(t *testing.T) {
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	primary := testConfig()
	primary.Users = SubjectUsers{Generate: func() string { return "public-42" }}
	extra := []Config{
		{Guard: "admin", Audience: "staff", Path: "staff/auth", Users: primary.Users},
		{Guard: "partner", Audience: "partner", Path: "partner/auth", Users: primary.Users},
	}
	client := laraveltest.New(t, laravel.Options{
		Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: primary, Guards: extra}},
		Routes: laravel.Routes{API: func(r *routing.Router, _ *config.Config) {
			r.Middleware(auth.Via(Authenticate).Optional(), RecordToken()).Get("/grant", func(r *web.Request) *web.Response {
				s := From(r)
				return web.JSON(s.TokenAbilities(r, models.User{ID: 1}))
			})
			r.Get("/protected-grant", func(r *web.Request) *web.Response {
				return From(r).Protect(func(r *web.Request, _ Principal) *web.Response {
					return web.JSON(From(r).CurrentToken(r).Abilities)
				})(r)
			})
		}},
	}, laraveltest.RefreshDatabase)
	client.PostJSON("/auth/register", creds()).AssertOK()
	ctx := client.Context()
	api := From(ctx)
	user := models.User{ID: 1}
	var absent *models.User
	if api.CurrentToken(ctx) != nil || api.TokenForUser(ctx, nil) != nil || api.TokenForUser(ctx, absent) != nil || api.TokenAbilities(ctx, user).Can("orders.read") {
		t.Fatal("guest acquired a grant")
	}
	issue := func(guard, grant string) (*Principal, string) {
		t.Helper()
		s, err := Guard(ctx, guard)
		if err != nil {
			t.Fatal(err)
		}
		pair, err := s.StartSession(ctx, 1, []string{grant})
		if err != nil {
			t.Fatal(err)
		}
		p, err := s.ClaimSession(ctx, pair.AccessToken)
		if err != nil || p == nil {
			t.Fatal("missing principal", err)
		}
		return p, pair.AccessToken
	}
	admin, _ := issue("admin", "admin.all")
	partner, _ := issue("partner", "partner.read")
	member, raw := issue("api", "orders.read")
	single := WithVerifiedToken(ctx, admin)
	if api.CurrentToken(single).Guard != "admin" || api.TokenForUser(single, &user).Subject != "public-42" || api.TokenForGuard(single, "api") != nil {
		t.Fatal("incorrect single-guard resolution")
	}
	both := WithVerifiedToken(single, partner)
	if api.CurrentToken(both) != nil || api.TokenForUser(both, user) != nil || api.TokenForGuard(both, "admin").Guard != "admin" {
		t.Fatal("ambiguous token or lost named guard")
	}
	active, err := WithGuard(both, "partner")
	if err != nil || !From(active).TokenAbilities(active, user).Can("partner.read") {
		t.Fatal("guard selection did not disambiguate", err)
	}
	member.Guard = "admin"
	member.ID = 9
	member.Abilities[0] = "*"
	all := WithVerifiedToken(both, member)
	grant := api.TokenForUser(all, user)
	if grant == nil || grant.Guard != "api" || !grant.Abilities.Can("orders.read") || grant.Abilities.Can("admin.all") || api.CurrentToken(all).Guard != "api" {
		t.Fatal("used editable fields in place of verified identity")
	}
	grant.Abilities[0] = "*"
	grant.Claims.Scope = "*"
	if api.TokenAbilities(all, user).Can("other") || api.TokenForUser(all, models.User{ID: 9}) != nil || api.TokenForUser(all, hostAdmin{ID: 1}) != nil {
		t.Fatal("grant escaped identity or snapshot")
	}
	if data, err := json.Marshal(api.CurrentToken(all)); err != nil || strings.Contains(string(data), "orders.read") {
		t.Fatal("token metadata exposed claims", err)
	}
	assumed := WithVerifiedToken(all, &Principal{Guard: "api", Abilities: Abilities{"*"}})
	if api.TokenAbilities(assumed, user).Can("other") || api.CurrentToken(ctx) != nil || api.CurrentToken(single).Guard != "admin" {
		t.Fatal("assumed principal or child context replaced a verified token")
	}
	for _, path := range []string{"/api/grant", "/api/protected-grant"} {
		got := client.WithToken(raw).GetJSON(path).AssertOK().JSON[[]string]()
		if len(got) != 1 || got[0] != "orders.read" {
			t.Fatal("request did not record its own token")
		}
	}
	if got := client.GetJSON("/api/grant").AssertOK().JSON[[]string](); len(got) != 0 {
		t.Fatal("grant survived the next request")
	}
}

func TestVerifiedHostToken(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { c.Users = memberUsers() })
	ctx := t.Context()
	createHostTables(t, f.db.Context(ctx))
	access, _ := f.register(t)
	p, err := f.ClaimSession(ctx, access)
	if err != nil || p == nil {
		t.Fatal("claim host token", err)
	}
	bound := WithVerifiedToken(ctx, p)
	member := hostMember{ID: 1}
	if f.TokenForUser(bound, &member) == nil || f.TokenForUser(bound, hostAdmin{ID: 1}) != nil || f.TokenForUser(bound, hostMember{ID: 2}) != nil {
		t.Fatal("host model mismatch")
	}
	other := *f.Server
	other.cfg.Connection = "elsewhere"
	if other.TokenForUser(bound, member) != nil {
		t.Fatal("cross-connection grant")
	}
	other.cfg.Connection = ""
	h := memberUsers()
	h.ProviderScope = "staff"
	other.cfg.Users = h
	if other.TokenForUser(bound, member) != nil {
		t.Fatal("grant crossed provider scopes")
	}
	h.ProviderScope = ""
	h.Namespace = "other"
	other.cfg.Users = h
	if other.TokenForUser(bound, member) != nil {
		t.Fatal("cross-namespace grant")
	}
	otherDB := setup(t, nil)
	if otherDB.CurrentToken(bound) != nil {
		t.Fatal("grant leaked across databases")
	}
}

func TestActingAsPolicyLookup(t *testing.T) {
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	client := laraveltest.New(t, laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: testConfig(), Guards: []Config{{Guard: "admin", Audience: "staff", Path: "admin/auth"}}}}}, laraveltest.RefreshDatabase)
	pair := client.PostJSON("/auth/register", creds()).AssertOK().JSON[TokenPair]()
	r := web.NewRequest(httptest.NewRequest("GET", "/", nil)).WithContext(client.Context())
	api := From(r)
	admin, err := Guard(r, "admin")
	if err != nil {
		t.Fatal(err)
	}
	user := models.User{ID: 1}
	actor := Principal{ID: 1, Abilities: Abilities{"read", "read"}}
	a := api.ActingAs(r, actor)
	actor.Abilities[0] = "*"
	token := api.TokenForUser(a, user)
	if token == nil || !token.Assumed || !token.Claims.Pinned || token.FamilyID != "lukk-acting-as" || token.Claims.Scope != "read" || api.CurrentToken(r) != nil {
		t.Fatal("lost request-scoped test grant")
	}
	ok := func(*web.Request) *web.Response { return web.NoContent() }
	if a.User[Principal]().VerifiedClaims() != nil || RequireConfirmation().Handle(a, ok).Status != 401 {
		t.Fatal("test grant authenticated a bearer")
	}
	if RequireAbility("read").Handle(a, ok).Status != 204 || RequirePinnedAbility(AbilitySessions).Handle(a, ok).Status != 403 {
		t.Fatal("test grant bypassed a gate")
	}
	both := admin.ActingAs(a, Principal{ID: 1, Abilities: Abilities{}})
	resource := both.User[Principal]().Resource()
	if resource.TokenPinned == nil || !*resource.TokenPinned || resource.Abilities == nil || len(resource.Abilities) != 0 {
		t.Fatal("empty test grant omitted from user resource")
	}
	if From(both).GuardName() != "admin" || From(both).CurrentToken(both).Guard != "admin" || !api.TokenAbilities(both, user).Can("read") || RequirePinnedAbility("read").Handle(both, ok).Status != 403 {
		t.Fatal("empty grant or guard selection lost")
	}
	none := api.ActingAs(a, Principal{ID: 1})
	if api.CurrentToken(none) != nil || RequireAbility("read").Handle(none, ok).Status != 403 || RequirePinnedAbility("read").Handle(none, ok).Status != 204 {
		t.Fatal("no grant inherited the prior pin")
	}
	real, err := api.ClaimSession(r, pair.AccessToken)
	if err != nil || real == nil {
		t.Fatal(err)
	}
	verified := api.ActingAs(both, *real)
	if api.TokenForGuard(verified, "admin") != nil || api.CurrentToken(verified).FamilyID != real.FamilyID || admin.ActingAs(verified, actor) != verified || ActingAs(verified, actor) != verified {
		t.Fatal("assumption overrode authenticated principal")
	}
	recorded := a.WithContext(WithVerifiedToken(a.Context(), real))
	if api.ActingAs(recorded, actor) != recorded || api.CurrentToken(recorded).FamilyID != real.FamilyID {
		t.Fatal("assumption overrode recorded token")
	}
}

func TestInvalidTestAndRouteAbilities(t *testing.T) {
	for _, check := range []func(){
		func() { RequireAbility("bad name") },
		func() {
			ActingAs(web.NewRequest(httptest.NewRequest("GET", "/", nil)), Principal{Abilities: Abilities{"bad name"}})
		},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatal("invalid grant accepted")
				}
			}()
			check()
		}()
	}
}

func TestRememberedTokenFollowsAccountStore(t *testing.T) {
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	cfg.Database.Connections = map[string]config.Connection{"tenant": {URL: "sqlite::memory:"}}
	client := laraveltest.New(t, laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: testConfig()}}}, laraveltest.RefreshDatabase)
	pair := client.PostJSON("/auth/register", creds()).AssertOK().JSON[TokenPair]()
	ctx := client.Context()
	p, err := From(ctx).ClaimSession(ctx, pair.AccessToken)
	if err != nil || p == nil {
		t.Fatal("claim", err)
	}
	ctx = WithVerifiedToken(ctx, p)
	user := models.User{ID: 1}
	if From(ctx).TokenForUser(ctx, user) == nil {
		t.Fatal("missing original grant")
	}
	other := db.Connection(ctx, "tenant")
	if From(other).TokenForUser(other, user) != nil {
		t.Fatal("grant crossed database pools")
	}
}
