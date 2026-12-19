//go:build integration

package lukk

import (
	"context"
	"encoding/json"
	"errors"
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

func TestAccessTokenBoundaries(t *testing.T) {
	t.Parallel()
	for length, want := range map[int]bool{0: false, 1: true, 16384: true, 16385: false} {
		if validTokenLength(strings.Repeat("x", length)) != want {
			t.Errorf("length %d", length)
		}
	}
	for input, count := range map[string]int{`{"sub":"1"}`: 0, `{"sub":"1","custom":7}`: 1} {
		var c claims
		if err := json.Unmarshal([]byte(input), &c); err != nil || len(c.Extra) != count || (c.Extra == nil) != (count == 0) {
			t.Fatalf("extra claims %#v, %v", c.Extra, err)
		}
	}
	f := setup(t, nil)
	token := jwt.New(f.method)
	token.Header["typ"] = "at+jwt"
	if _, err := f.verificationKey(token); err != nil {
		t.Fatal(err)
	}
	token.Method = jwt.SigningMethodRS256
	if _, err := f.verificationKey(token); err == nil {
		t.Fatal("mismatched method")
	}
	token.Method = f.method
	f.keys = nil
	if _, err := f.verificationKey(token); err == nil {
		t.Fatal("missing verification key")
	}
}

func TestApplicationClaimsWireShape(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	now := f.now().Unix()
	a := &account{subject: "1"}
	for _, pinned := range []bool{false, true} {
		family := &family{ID: "family", Created: now}
		m := &mintData{extra: object{"custom": true}, legacyScope: 42}
		if pinned {
			family.Scope = new("")
		} else {
			m.derived = new("")
		}
		raw, err := f.sign(t.Context(), a, family, now, m)
		if err != nil {
			t.Fatal(err)
		}
		var payload jwt.MapClaims = jwt.MapClaims{}
		if _, _, err = jwt.NewParser().ParseUnverified(raw, payload); err != nil {
			t.Fatal(err)
		}
		if payload["aud"] != "lukk" || payload["custom"] != true || payload["scope"] != nil || payload["amr"] != nil || (payload["pin"] == true) != pinned {
			t.Fatalf("unexpected claims %v", payload)
		}
	}
}

func TestVerificationAndRevocationErrors(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	raw, _ := f.register(t)
	if err := f.RevokeAccess(t.Context(), "unknown"); err != nil {
		t.Fatal("unknown tokens should be ignored", err)
	}
	c := f.verify(raw)
	c.IssuedAt = jwt.NewNumericDate(time.Unix(0, 0))
	f.cfg.TokenVerifier = verifyFunc(func(context.Context, string) (*AccessClaims, error) { return c, nil })
	ctx := t.Context()
	if verified, err := f.verifyAccess(ctx, raw, true); err != nil || verified == nil {
		t.Fatal("epoch issuance rejected", err)
	}
	unavailable := errors.New("store unavailable")
	store := &sharedRevocations{readErr: unavailable, families: map[string]time.Time{}}
	f.cfg.Denylist = store
	if verified, err := f.verifyAccess(ctx, raw, true); verified != nil || !errors.Is(err, unavailable) {
		t.Fatal("revocation lookup error lost", err)
	}
	if err := f.RevokeAccess(ctx, raw); !errors.Is(err, unavailable) {
		t.Fatal(err)
	}
	store.readErr = nil
	store.writeErr = unavailable
	q := request{Server: f.Server, now: f.now().Unix()}
	if spent, err := q.spendBearer(ctx, raw); spent || !errors.Is(err, unavailable) {
		t.Fatal("failed publication counted as spent", spent, err)
	}
	store.writeErr = nil
	if spent, err := q.spendBearer(ctx, raw); !spent || err != nil {
		t.Fatal("retry failed", spent, err)
	}
}

type familyPublicationLog struct {
	*sharedRevocations
	ids []string
}

func (d *familyPublicationLog) RevokeFamily(_ context.Context, id string, _ time.Time) error {
	d.ids = append(d.ids, id)
	return nil
}

func TestLocalRevocationPublishedOnce(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	raw, _ := f.register(t)
	c := f.verify(raw)
	store := &familyPublicationLog{sharedRevocations: &sharedRevocations{}}
	f.cfg.Denylist = store
	q := request{Server: f.Server, claims: c, a: &account{id: 1}, f: &family{ID: c.Family}, now: f.now().Unix()}
	if err := q.withTransaction(t.Context(), func() error {
		refusal, err := q.revokeFromSession(false)
		if refusal != nil {
			t.Error(refusal)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(store.ids) != 1 || store.ids[0] != c.Family {
		t.Fatal(store.ids)
	}
}

func TestMissingTokenSubject(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	raw, err := f.sign(t.Context(), &account{}, &family{ID: "family"}, f.now().Unix(), &mintData{})
	if err != nil {
		t.Fatal(err)
	}
	if f.parse(raw) != nil {
		t.Fatal("accepted signed token with empty subject")
	}
}

func TestSuccessfulLogoutDoesNotChargeMisses(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	_, refresh := f.register(t)
	ctx := t.Context()
	if _, err := f.db.ExecContext(ctx, "CREATE TRIGGER reject_charge BEFORE UPDATE ON lukk_limits BEGIN SELECT RAISE(ABORT, 'unexpected charge'); END"); err != nil {
		t.Fatal(err)
	}
	if err := f.EndSession(ctx, "", []string{refresh}, "client"); err != nil {
		t.Fatal(err)
	}
}
