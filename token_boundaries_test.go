//go:build integration

package lukk

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type methodBoundaryCase struct {
	name    string
	methods []string
	valid   bool
}

func methodBoundaryCases() []methodBoundaryCase {
	return []methodBoundaryCase{
		{"html", []string{strings.Repeat("<&>", 20)}, true},
		{"opaque", []string{"pwd mfa", "mfa\t", "\x00", "webauthn\u00a0mfa"}, true},
		{"slash limit", []string{strings.Repeat("/", 64), strings.Repeat("/", 60) + "a"}, true},
		{"slash overflow", []string{strings.Repeat("/", 64), strings.Repeat("/", 60) + "ab"}, false},
		{"unicode overflow", []string{strings.Repeat("é", 30), strings.Repeat("é", 20)}, false},
		{"surrogate overflow", []string{strings.Repeat("🙂", 16), strings.Repeat("🙂", 5)}, false},
	}
}

func TestSessionMethodEncodingBoundaries(t *testing.T) {
	t.Parallel()
	for _, tc := range methodBoundaryCases() {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t, nil)
			f.register(t)
			ctx := t.Context()
			pair, err := f.StartSessionWith(ctx, 1, SessionOptions{Methods: tc.methods})
			if !tc.valid {
				if err == nil || pair != (TokenPair{}) {
					t.Fatal("oversized authentication methods accepted")
				}
				if rows, err := f.SessionsForSubject(ctx, "1"); err != nil || len(rows) != 1 {
					t.Fatal("invalid methods created a session", err)
				}
				if got := storedMethods(strings.Join(tc.methods, " ")); got != nil {
					t.Fatal("oversized methods restored from storage")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			rotated, err := f.RotateRefreshToken(ctx, pair.RefreshToken)
			if err != nil {
				t.Fatal(err)
			}
			for _, token := range []string{pair.AccessToken, rotated.AccessToken} {
				if c := f.verify(token); c == nil || !slices.Equal(c.AMR, tc.methods) {
					t.Fatal("authentication methods changed on mint or rotation")
				}
			}
		})
	}
}

func signBoundaryToken(t *testing.T, s *Server, id string, values jwt.MapClaims) string {
	t.Helper()
	wire := jwt.MapClaims{"sub": "1", "iss": s.cfg.Issuer, "aud": s.cfg.Audience, "jti": id, "exp": s.now().Unix() + 120}
	for key, value := range values {
		wire[key] = value
	}
	token := jwt.NewWithClaims(s.method, wire)
	token.Header["typ"] = "at+jwt"
	raw, err := token.SignedString(s.cfg.SigningKey)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestCoIssuerFractionalExpiry(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		leeway int64
	}{{"exact", 0}, {"with leeway", 5}} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t, func(c *Config) { c.NoLeeway = tc.leeway == 0; c.Leeway = tc.leeway })
			f.register(t)
			ctx := t.Context()
			last := f.nowAt.Unix()
			exp := float64(last-tc.leeway) + 0.25
			f.nowAt = f.nowAt.Add(900 * time.Millisecond)
			claims := jwt.MapClaims{"exp": exp, "auth_time": " +00042.5 "}
			live := signBoundaryToken(t, f.Server, "live", claims)
			logout := signBoundaryToken(t, f.Server, "logout", claims)
			if p, err := f.ClaimSession(ctx, live); err != nil || p == nil || p.VerifiedClaims().AuthTime != 42 {
				t.Fatal("fractional expiry or numeric sign-in time", err)
			}
			if err := f.EndSession(ctx, logout, nil, "client"); err != nil {
				t.Fatal(err)
			}
			if err := f.Prune(ctx, 30); err != nil {
				t.Fatal(err)
			}
			if p, err := f.ClaimSession(ctx, logout); err != nil || p != nil {
				t.Fatal("denial expired before bearer", err)
			}
			f.nowAt = time.Unix(last+1, 0)
			if p, err := f.ClaimSession(ctx, live); err != nil || p != nil {
				t.Fatal("fractional expiry extended past the final second", err)
			}
		})
	}
}

// Both the preliminary callback decision and the locked rotation must
// accept the same boundary. Check the actual successor, not just its status.
func TestRefreshHookBoundaries(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, refusal string }{
		{"expiry", "expired"}, {"grace", "reuse"}, {"revocation", "revoked"}, {"missing", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			var claims, grants []TokenContext
			f := setup(t, func(c *Config) {
				c.Grace = 3
				if tc.name == "expiry" {
					c.RefreshTTL = 3
				}
				c.Hooks.TokenClaimsUsing = func(_ context.Context, tok TokenContext) (map[string]any, error) {
					claims = append(claims, tok)
					return object{"revision": len(claims)}, nil
				}
				c.Hooks.AbilitiesUsing = func(_ context.Context, tok TokenContext) ([]string, error) {
					grants = append(grants, tok)
					return []string{fmt.Sprintf("orders.read.%d", len(grants))}, nil
				}
			})
			access, raw := f.register(t)
			original := f.verify(access)
			if original == nil {
				t.Fatal("missing initial claims")
			}
			switch tc.name {
			case "grace":
				if _, err := f.RotateRefreshToken(ctx, raw); err != nil {
					t.Fatal(err)
				}
			case "revocation":
				if err := f.RevokeSession(ctx, original.Family); err != nil {
					t.Fatal(err)
				}
			case "missing":
				raw = secret()
			}
			if tc.name == "expiry" || tc.name == "grace" {
				f.nowAt = f.nowAt.Add(3 * time.Second)
				next := len(claims) + 1
				pair, err := f.RotateRefreshToken(ctx, raw)
				if err != nil {
					t.Fatal(err)
				}
				c := f.verify(pair.AccessToken)
				if c == nil || c.Family != original.Family || c.AuthTime != original.AuthTime || string(c.Extra["revision"]) != strconv.Itoa(next) || c.Scope != fmt.Sprintf("orders.read.%d", next) {
					t.Fatal("wrong claims or abilities at rotation deadline")
				}
				if len(claims) != next || !slices.Equal(claims, grants) || claims[next-1].FamilyID != original.Family {
					t.Fatal("rotation hooks disagreed on the family or ran more than once")
				}
				f.nowAt = f.nowAt.Add(time.Second)
			}
			before := len(claims)
			requireRefreshReason(t, f, raw, tc.refusal)
			if len(claims) != before || len(grants) != before {
				t.Fatal("refusal called application hooks")
			}
		})
	}
}

func TestSessionEvidenceRequiresValidUnicode(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t, nil)
	_, refresh := f.register(t)
	for _, record := range []string{
		`["pwd","mfa","\ud800"]`,
		`{"amr":["pwd","mfa"],"auth_time":23,"note":"\udc00"}`,
	} {
		f.cfg.RefreshTokens = jsonAuthenticationStore{record: record}
		pair, err := f.RotateRefreshToken(ctx, refresh)
		if err != nil {
			t.Fatal(err)
		}
		refresh = pair.RefreshToken
		if c := f.verify(pair.AccessToken); c == nil || c.AuthTime != -1 || c.AMR != nil {
			t.Fatal("malformed evidence survived rotation")
		}
	}
}
