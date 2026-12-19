//go:build integration

package lukk

import (
	"context"
	"database/sql"
	"errors"
	"net/http/httptest"
	"slices"
	"testing"

	"go.laravel.com/db"
	"go.laravel.com/web"
)

func TestDerivedGrantLookup(t *testing.T) {
	ctx := t.Context()
	token := TokenContext{UserID: 1}
	f := setup(t, nil)
	f.register(t)
	if grant, err := f.AbilitiesFor(ctx, token); err != nil || grant != nil {
		t.Fatal("disabled grant", grant, err)
	}
	if claims, err := f.CustomClaimsFor(ctx, token); err != nil || claims == nil || len(claims) != 0 {
		t.Fatal("missing claims callback", err)
	}
	f = setup(t, func(c *Config) { c.Abilities = true })
	f.register(t)
	if grant, err := f.AbilitiesFor(ctx, token); err != nil || grant == nil || len(grant) != 0 {
		t.Fatal("enabled empty grant", grant, err)
	}
	if err := f.SetAbilities(ctx, 1, []string{"orders.*", "read", "read"}); err != nil {
		t.Fatal(err)
	}
	grant, err := f.AbilitiesFor(ctx, TokenContext{Subject: "1"})
	if err != nil || !slices.Equal(grant, Abilities{"orders.*", "read"}) {
		t.Fatal("wrong stored grant", grant, err)
	}
	rollback := errors.New("roll back")
	err = db.Transaction(f.db.Context(ctx), func(tx context.Context) error {
		if _, err := db.Exec(tx, "UPDATE lukk_users SET scope=? WHERE id=1", "invalid,scope"); err != nil {
			return err
		}
		if grants, err := f.AbilitiesFor(tx, token); err == nil || grants != nil {
			t.Fatal("ignored transaction or invalid grant")
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatal(err)
	}
	if grant, err := f.AbilitiesFor(ctx, token); err != nil || !grant.Can("orders.read") {
		t.Fatal("ignored rollback", err)
	}
}

func TestMintPolicyContext(t *testing.T) {
	ctx := t.Context()
	proposed := map[string]any{"role": "reader", "sub": "reserved"}
	var abilities, claims []TokenContext
	var fault error
	f := setup(t, func(c *Config) {
		c.Guard = "members"
		c.Users = mappedUsers{subject: "member-A"}
		c.Hooks.AbilitiesUsing = func(_ context.Context, token TokenContext) ([]string, error) {
			abilities = append(abilities, token)
			return []string{"read", "read", "0"}, fault
		}
		c.Hooks.TokenClaimsUsing = func(_ context.Context, token TokenContext) (map[string]any, error) {
			claims = append(claims, token)
			return proposed, fault
		}
	})
	access, _ := f.register(t)
	issued := f.verify(access)
	if issued.Subject != "member-A" || issued.Scope != "read 0" {
		t.Fatal("issuer did not protect the subject or derive the grant")
	}
	expected := TokenContext{Guard: "members", UserID: 1, Subject: "member-A", FamilyID: issued.Family}
	grant, err := f.AbilitiesFor(ctx, TokenContext{Subject: expected.Subject, FamilyID: issued.Family})
	if err != nil || !slices.Equal(grant, Abilities{"read", "0"}) {
		t.Fatal("wrong derived grant", err)
	}
	values, err := f.CustomClaimsFor(ctx, TokenContext{UserID: 1, FamilyID: issued.Family})
	if err != nil || values["role"] != "reader" || values["sub"] != "reserved" {
		t.Fatal("wrong proposed claims", err)
	}
	delete(values, "role")
	if proposed["role"] != "reader" || !slices.Equal(abilities, []TokenContext{expected, expected}) || !slices.Equal(claims, abilities) {
		t.Fatal("lookups changed claims or disagreed with the issuer")
	}
	for _, bad := range []TokenContext{{Guard: "staff", UserID: 1}, {UserID: 2}, {Subject: "Member-A"}, {Subject: "member-B", UserID: 1}, {}} {
		if _, err := f.CustomClaimsFor(ctx, bad); err == nil {
			t.Fatal("invalid context accepted", bad)
		}
		if _, err := f.AbilitiesFor(ctx, bad); err == nil {
			t.Fatal("invalid context accepted", bad)
		}
	}
	pinned := expected
	pinned.Pinned = true
	if _, err := f.AbilitiesFor(ctx, pinned); err == nil {
		t.Fatal("derived a pinned grant")
	}
	if len(abilities) != 2 || len(claims) != 2 {
		t.Fatal("policy ran on an invalid context")
	}
	if _, err := f.CustomClaimsFor(ctx, pinned); err != nil || claims[2] != pinned {
		t.Fatal("claims lost pin", err)
	}
	fault = errors.New("policy error")
	if g, err := f.AbilitiesFor(ctx, expected); !errors.Is(err, fault) || g != nil {
		t.Fatal("ignored ability error", err)
	}
	if c, err := f.CustomClaimsFor(ctx, expected); !errors.Is(err, fault) || c != nil {
		t.Fatal("ignored claims error", err)
	}
	if sessions, err := f.SessionsForSubject(ctx, expected.Subject); err != nil || len(sessions) != 1 {
		t.Fatal("lookup created a session", err)
	}
}

func TestMintPolicyRequiresAnAccount(t *testing.T) {
	for _, users := range []UserProvider{DatabaseUsers{}, wrongOwner{}} {
		f := setup(t, func(c *Config) { c.Users = users })
		if _, err := f.CustomClaimsFor(t.Context(), TokenContext{UserID: 1}); !errors.Is(err, sql.ErrNoRows) {
			t.Fatal("accepted missing or mismatched account", err)
		}
	}
}

func TestRateLimitKey(t *testing.T) {
	req := httptest.NewRequest("GET", "https://example.test/", nil)
	req.RemoteAddr = "[2001:db8:0:1:abcd::1]:443"
	r := web.NewRequest(req)
	f := setup(t, func(c *Config) {
		c.Hooks.RateLimitKeyUsing = func(r *web.Request) string { return r.Header.Get("X-Test-Caller") }
	})
	if got := f.RateLimitKey(r); got != "2001:db8:0:1::/64" {
		t.Fatal(got)
	}
	r.Header.Set("X-Test-Caller", "0")
	if got := f.RateLimitKey(r); got != "0" {
		t.Fatal(got)
	}
}
