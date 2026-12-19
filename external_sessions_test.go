//go:build integration

package lukk

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/str"
	"go.laravel.com/web"
)

func coIssued(t *testing.T, s *Server, subject, id string, fid any) string {
	t.Helper()
	now := s.now().Unix()
	c := jwt.MapClaims{"sub": subject, "iss": s.cfg.Issuer, "aud": s.audiences()[0], "iat": now, "nbf": now, "exp": now + 600, "jti": id}
	if fid != nil {
		c["fid"] = fid
	}
	token := jwt.NewWithClaims(s.method, c)
	token.Header["typ"] = "at+jwt"
	raw, err := token.SignedString(s.cfg.SigningKey)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestCoIssuedSessionActions(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		fid  any
		want string
	}{
		{"absent", nil, ""}, {"empty", "", ""}, {"numeric", 42, "42"}, {"opaque", "sess_42", "sess_42"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			f := setup(t, func(c *Config) { c.ClaimSeconds = 600 })
			local, _ := f.register(t)
			raw := coIssued(t, f.Server, "1", "co-issued", tc.fid)
			p, err := f.ClaimSession(ctx, raw)
			if err != nil || p == nil || p.AuthIdentifier() != "1" || p.FamilyID != tc.want || p.VerifiedClaims().Family != tc.want {
				t.Fatal("incorrect external principal", err)
			}
			if rows, err := f.SessionsForSubject(ctx, "1"); err != nil || len(rows) != 1 || rows[0].Claimed != nil {
				t.Fatal("claim affected local sessions", err)
			}
			err = f.RevokeOtherSessions(ctx, raw)
			if tc.want == "" {
				refusal := requireRefusal(t, err, 409, "")
				if !strings.Contains(refusal.Message, "DELETE /auth/sessions") {
					t.Fatal("missing alternative")
				}
				f.call(t, 200, "GET", "/user", nil, local, "")
			} else {
				if err != nil {
					t.Fatal(err)
				}
				f.call(t, 401, "GET", "/user", nil, local, "")
			}
			f.call(t, 200, "GET", "/user", nil, raw, "")
			if err := f.RevokeAllSessions(ctx, raw); err != nil {
				t.Fatal(err)
			}
			for _, token := range []string{raw, local} {
				if c, err := f.Verify(ctx, token); err != nil || c != nil {
					t.Fatal("logout-all missed a bearer", err)
				}
			}
			sibling := coIssued(t, f.Server, "1", "sibling", tc.fid)
			c, err := f.Verify(ctx, sibling)
			if err != nil || (c == nil) != (tc.want != "") {
				t.Fatal("unexpected revocation scope", err)
			}
		})
	}
}

func TestCoIssuedSessionBoundaries(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	local, _ := f.register(t)
	ctx := t.Context()
	fid := f.verify(local).Family
	if err := f.RevokeSession(ctx, fid); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, subject string
		fid           any
	}{
		{"revoked", "1", fid},
		{"missing subject", "2", nil}, {"noncanonical", "01", 42}, {"malformed subject", "1\x00", nil}, {"malformed family", "1", "x\x00y"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.call(t, 401, "GET", "/user", nil, coIssued(t, f.Server, tc.subject, "token", tc.fid), "")
		})
	}
	raw := coIssued(t, f.Server, "1", "token", "sess_42")
	if err := f.RevokeAccess(ctx, raw); err != nil {
		t.Fatal(err)
	}
	f.call(t, 401, "GET", "/user", nil, raw, "")
	next := coIssued(t, f.Server, "1", "successor", "sess_42")
	f.call(t, 200, "GET", "/user", nil, next, "")
	if err := f.RevokeSession(ctx, "sess_42"); err != nil {
		t.Fatal(err)
	}
	f.call(t, 401, "GET", "/user", nil, next, "")
	cfg := f.cfg
	cfg.LocalSessionsOnly = true
	closed, err := NewWithDatabase(f.db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, fid := range []any{nil, 42, str.UUID(), secret()} {
		if p, err := closed.ClaimSession(ctx, coIssued(t, closed, "1", "fresh", fid)); err != nil || p != nil {
			t.Fatal("strict guard accepted external token", err)
		}
	}
}

func TestCoIssuedConfirmation(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	f.register(t)
	checkExternalConfirmation(t, f)
}

func checkExternalConfirmation(t *testing.T, f *fixture) {
	t.Helper()
	ctx := t.Context()
	one := coIssued(t, f.Server, "1", "one", 42)
	two := coIssued(t, f.Server, "1", "two", "42")
	proof, err := f.ConfirmPassword(ctx, "caller", one, "password")
	if err != nil {
		t.Fatal(err)
	}
	f.call(t, 200, "GET", "/auth/account/export", nil, two, proof)
	for _, fid := range []any{nil, 43} {
		other := coIssued(t, f.Server, "1", "other", fid)
		if r := f.call(t, 423, "GET", "/auth/account/export", nil, other, proof); r["reason"] != "confirmation_session_mismatch" {
			t.Fatal("wrong proof refusal")
		}
	}
	if err := f.RevokeAccess(ctx, two); err != nil {
		t.Fatal(err)
	}
	f.call(t, 401, "GET", "/auth/account/export", nil, two, proof)
	f.call(t, 200, "GET", "/auth/account/export", nil, one, proof)
	if err := f.EndSession(ctx, one, nil, "caller"); err != nil {
		t.Fatal(err)
	}
	f.call(t, 401, "GET", "/auth/account/export", nil, coIssued(t, f.Server, "1", "three", 42), proof)
}

func TestCoIssuedLaravelMiddleware(t *testing.T) {
	t.Parallel()
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	c := testConfig()
	c.Path = "members/auth"
	client := laraveltest.New(t, laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: c, Guards: []Config{{Guard: "staff", Audience: "staff", Path: "office", DisableLogoutAll: true}}}},
		Routes: laravel.Routes{API: func(r *routing.Router, _ *config.Config) {
			r.Middleware(auth.Via(Authenticate), RequireConfirmation()).Get("/sensitive", func(*web.Request) *web.Response { return web.NoContent() })
		}},
	}, laraveltest.RefreshDatabase)
	ctx := client.Context()
	s := From(ctx)
	client.PostJSON("/members/auth/register", creds()).AssertOK()
	other := creds()
	other["email"] = "other@example.com"
	client.PostJSON("/members/auth/register", other).AssertOK()
	raw := coIssued(t, s, "1", "one", nil)
	client.WithToken(raw).GetJSON("/api/sensitive").AssertStatus(423)
	proof, err := s.ConfirmPassword(ctx, "caller", raw, "password")
	if err != nil {
		t.Fatal(err)
	}
	client.WithToken(raw).WithHeader("X-Lukk-Confirmation", proof).GetJSON("/api/sensitive").AssertStatus(204)
	client.WithToken(coIssued(t, s, "2", "two", nil)).WithHeader("X-Lukk-Confirmation", proof).GetJSON("/api/sensitive").AssertStatus(423)
	body := client.WithToken(raw).DeleteJSON("/members/auth/sessions/others", nil).AssertStatus(409).JSON[object]()
	if !strings.Contains(body["message"].(string), "DELETE /members/auth/sessions") {
		t.Fatal("wrong revocation path")
	}
	staff, err := Guard(ctx, "staff")
	if err != nil {
		t.Fatal(err)
	}
	staffToken := coIssued(t, staff, "1", "one", nil)
	body = client.WithToken(staffToken).DeleteJSON("/office/sessions/others", nil).AssertStatus(409).JSON[object]()
	if strings.Contains(body["message"].(string), "DELETE") {
		t.Fatal("advertised disabled route")
	}
	client.WithToken(raw).PostJSON("/office/session/claim", object{}).AssertStatus(401)
	client.WithToken(raw).DeleteJSON("/members/auth/sessions", nil).AssertStatus(204)
	client.WithToken(staffToken).PostJSON("/office/session/claim", object{}).AssertStatus(204)
}

func TestCoIssuedRevocationFailure(t *testing.T) {
	t.Parallel()
	d := &sharedRevocations{tokens: map[string]time.Time{}, families: map[string]time.Time{}}
	f := setup(t, func(c *Config) { c.Denylist = d })
	local, _ := f.register(t)
	ctx := t.Context()
	raw := coIssued(t, f.Server, "1", "co-issued", nil)
	d.writeErr = errors.New("store unavailable")
	if err := f.RevokeAccess(ctx, raw); !errors.Is(err, d.writeErr) {
		t.Fatal("lost access revocation failure", err)
	}
	if err := f.RevokeSession(ctx, "outside"); !errors.Is(err, d.writeErr) {
		t.Fatal("lost family revocation failure", err)
	}
	if err := f.RevokeAllSessions(ctx, raw); !errors.Is(err, d.writeErr) {
		t.Fatal("lost revocation failure", err)
	}
	retry := coIssued(t, f.Server, "1", "retry", "outside")
	if err := f.EndSession(ctx, retry, nil, "caller"); !errors.Is(err, d.writeErr) {
		t.Fatal("lost logout failure", err)
	}
	d.writeErr = nil
	f.call(t, 200, "GET", "/user", nil, retry, "")
	if err := f.EndSession(ctx, retry, nil, "caller"); err != nil {
		t.Fatal(err)
	}
	f.call(t, 401, "GET", "/user", nil, retry, "")
	f.call(t, 200, "GET", "/user", nil, local, "")
	f.call(t, 200, "GET", "/user", nil, raw, "")
	if err := f.RevokeAllSessions(ctx, raw); err != nil {
		t.Fatal(err)
	}
	if !d.tokens["co-issued"].Equal(f.nowAt.Add(time.Duration(600+f.cfg.Leeway) * time.Second)) {
		t.Fatal("wrong token revocation lifetime")
	}
}

func TestCoIssuedPasswordChange(t *testing.T) {
	t.Parallel()
	var changed bool
	f := setup(t, func(c *Config) {
		c.PreserveSessionsOnReset = true
		c.Hooks.OnEvent = func(_ context.Context, e Event) {
			if e.Kind == PasswordChanged {
				changed = true
			}
		}
	})
	local, _ := f.register(t)
	raw := coIssued(t, f.Server, "1", "change", nil)
	if err := f.ChangePassword(t.Context(), "caller", raw, PasswordChange{"password", "changed1", "changed1"}); err != nil || !changed {
		t.Fatal("password change treated as reset", err)
	}
	f.call(t, 401, "GET", "/user", nil, local, "")
}

func TestCoIssuedLogoutBeforePruning(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	f.register(t)
	ctx := t.Context()
	for _, id := range []string{"first", "next"} {
		raw := coIssued(t, f.Server, "1", id, "remote")
		f.call(t, 200, "GET", "/user", nil, raw, "")
		if err := f.EndSession(ctx, raw, nil, "caller"); err != nil {
			t.Fatal(err)
		}
		reader, err := NewWithDatabase(f.db, f.cfg)
		if err != nil {
			t.Fatal(err)
		}
		reader.now = f.now
		if c, err := reader.Verify(ctx, raw); err != nil || c != nil {
			t.Fatal("logout did not persist", id, err)
		}
		f.nowAt = f.nowAt.Add(time.Duration(max(f.cfg.AccessTTL, 600)+f.cfg.Leeway) * time.Second)
	}
}

func TestCoIssuedFamilyWithoutTokenID(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	f.register(t)
	ctx := t.Context()
	raw := coIssued(t, f.Server, "1", "", "remote")
	if err := f.RevokeAccess(ctx, raw); err == nil {
		t.Fatal("cannot revoke one token without an ID")
	}
	f.call(t, 200, "GET", "/user", nil, raw, "")
	if err := f.EndSession(ctx, raw, nil, "caller"); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{raw, "malformed"} {
		r := f.send("GET", "/user", nil, token, "")
		if r.Code != 401 || !strings.Contains(r.Header().Get("WWW-Authenticate"), `error="invalid_token"`) {
			t.Fatal("wrong challenge for rejected bearer", r.Code)
		}
	}
	f.call(t, 200, "GET", "/user", nil, coIssued(t, f.Server, "1", "", "other"), "")
}
