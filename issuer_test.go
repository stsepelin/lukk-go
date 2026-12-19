//go:build integration

package lukk

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"go.laravel.com/db"
)

type testIssuer struct {
	JWTIssuer
	fail string
}

func (i *testIssuer) AccessToken(ctx context.Context, tc TokenContext, t *jwt.Token) (string, error) {
	if !db.InTransaction(ctx) || tc.Subject != "1" || tc.FamilyID == "" || tc.Guard != "api" {
		return "", errors.New("missing mint context")
	}
	if exp, err := t.Claims.GetExpirationTime(); err != nil || exp == nil {
		return "", errors.New("issuer cannot read expiry")
	}
	if aud, err := t.Claims.GetAudience(); err != nil || len(aud) == 0 {
		return "", errors.New("issuer cannot read audience")
	}
	switch i.fail {
	case "sign":
		return "", errors.New("test signing failure")
	case "alter":
		t.Claims = jwt.MapClaims{"sub": "someone-else"}
	case "signature":
		return t.SignedString([]byte(secret()))
	}
	return i.JWTIssuer.AccessToken(ctx, tc, t)
}
func (i *testIssuer) NewRefreshSecret() (string, error) {
	switch i.fail {
	case "random":
		return "", errors.New("test random failure")
	case "short":
		return "short", nil
	}
	return i.JWTIssuer.NewRefreshSecret()
}
func (*testIssuer) Hash(input string) [32]byte { return sha256.Sum256([]byte("test:" + input)) }

func TestConfiguredTokenIssuer(t *testing.T) {
	issuer := &testIssuer{}
	f := setup(t, func(c *Config) {
		c.Audience = "api,client"
		issuer.SigningKey = c.SigningKey
		c.TokenIssuer = issuer
		c.Hooks.TokenClaimsUsing = func(context.Context, TokenContext) (map[string]any, error) {
			return map[string]any{"color": "blue"}, nil
		}
	})
	access, raw := f.register(t)
	ctx := f.db.Context(t.Context())
	if _, _, err := f.cfg.RefreshTokens.FindByHash(ctx, "api", f.bucket(raw)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("default digest persisted", err)
	}
	for _, failure := range []string{"sign", "alter", "signature", "random", "short"} {
		issuer.fail = failure
		if pair, err := f.RotateRefreshToken(ctx, raw); err == nil || errors.Is(err, ErrInvalidRefreshToken) || pair != (TokenPair{}) {
			t.Fatal("expected issuer failure", failure, err)
		}
		if _, stored, err := f.cfg.RefreshTokens.FindByHash(ctx, "api", f.refreshDigest(raw)); err != nil || stored.Rotated != nil {
			t.Fatal("issuer failure consumed refresh token", failure, err)
		}
	}
	issuer.fail = ""
	next := f.call(t, 200, "POST", "/auth/refresh", object{"refresh_token": raw}, "", "")
	f.call(t, 204, "POST", "/auth/logout", object{"refresh_token": next["refresh_token"]}, "", "")
	f.call(t, 401, "GET", "/user", nil, access, "")
}

func TestIssuedTokenWireFormat(t *testing.T) {
	for _, tc := range []struct {
		name, audience string
		want           any
	}{
		{"single", "api", "api"}, {"filtered", ", api, ,0", "api"}, {"multiple", "api, reports", []any{"api", "reports"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t, func(c *Config) { c.Audience = tc.audience })
			access, refresh := f.register(t)
			next, err := f.RotateRefreshToken(t.Context(), refresh)
			if err != nil {
				t.Fatal(err)
			}
			uuid := regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
			var family, jti string
			for _, token := range []string{access, next.AccessToken} {
				c := jwt.MapClaims{}
				if _, _, err := jwt.NewParser().ParseUnverified(token, c); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(c["aud"], tc.want) {
					t.Error("wrong audience format")
				}
				fid, _ := c["fid"].(string)
				id, _ := c["jti"].(string)
				if !uuid.MatchString(id) || !uuid.MatchString(fid) || family != "" && family != fid || jti == id {
					t.Error("unexpected family or token identifier")
				}
				family, jti = fid, id
			}
			hex := regexp.MustCompile("^[a-f0-9]{64}$")
			if !hex.MatchString(refresh) || !hex.MatchString(next.RefreshToken) || refresh == next.RefreshToken {
				t.Error("unexpected refresh secret format")
			}
		})
	}
}

func TestPublicVerifierAlgorithms(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		alg   string
		curve elliptic.Curve
	}{
		{"RS384", nil}, {"RS512", nil}, {"ES384", elliptic.P384()}, {"ES512", elliptic.P521()},
	} {
		t.Run(tc.alg, func(t *testing.T) {
			var key crypto.Signer = rsaKey
			if tc.curve != nil {
				ec, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				key = ec
			}
			f := setup(t, func(c *Config) { c.Algorithm, c.KeyID, c.SigningKey = tc.alg, "123", key })
			token, _ := f.register(t)
			cfg := VerifierConfig{Issuer: f.cfg.Issuer, Audience: f.cfg.Audience, Algorithm: tc.alg, Keys: map[string]any{"123": key.Public()}, Denylist: f.Server}
			v, err := NewVerifierWithConfig(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if c, err := v.Verify(t.Context(), token); err != nil || c == nil || c.Subject != "1" {
				t.Fatal("public verification failed", err)
			}
			var jwks struct {
				Keys []struct{ Kid, Alg, X, Y string }
			}
			if err := json.Unmarshal(v.JWKS(nil).Body, &jwks); err != nil || len(jwks.Keys) != 1 || jwks.Keys[0].Kid != "123" || jwks.Keys[0].Alg != tc.alg {
				t.Fatal("incorrect public key metadata", err)
			}
			if tc.curve != nil {
				for _, value := range []string{jwks.Keys[0].X, jwks.Keys[0].Y} {
					raw, err := base64.RawURLEncoding.DecodeString(value)
					if err != nil || len(raw) != (tc.curve.Params().BitSize+7)/8 {
						t.Fatal("incorrect EC coordinate width", err)
					}
				}
				cfg.Algorithm = "ES256"
				if _, err := NewVerifierWithConfig(cfg); err == nil {
					t.Fatal("mismatched curve accepted")
				}
			} else {
				defaults, err := NewVerifier(cfg.Issuer, ", "+cfg.Audience+",0,", cfg.Keys, cfg.Denylist)
				if err != nil {
					t.Fatal(err)
				}
				if c, err := defaults.Verify(t.Context(), token); err != nil || c != nil {
					t.Fatal("RS256 verifier accepted a different algorithm", err)
				}
			}
		})
	}
}

func TestMissingPinUsesOnlyMatchingLocalGrant(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	f.register(t)
	for _, grant := range [][]string{{}, {"orders.read"}} {
		pair, err := f.StartSession(t.Context(), 1, grant)
		if err != nil {
			t.Fatal(err)
		}
		original := f.verify(pair.AccessToken)
		issue := func(scope string) string {
			c := *original
			c.Pinned = false
			c.Scope = scope
			tok := jwt.NewWithClaims(f.method, c)
			tok.Header["typ"] = "at+jwt"
			raw, err := tok.SignedString(f.cfg.SigningKey)
			if err != nil {
				t.Fatal(err)
			}
			return raw
		}
		access := issue(original.Scope)
		p, err := f.ClaimSession(t.Context(), access)
		if err != nil || p == nil || !p.Pinned || p.VerifiedClaims().Pinned || p.Can(AbilitySessions) {
			t.Fatal("did not recover restricted grant", err)
		}
		f.call(t, 403, "DELETE", "/auth/sessions", nil, access, "")
		f.call(t, 401, "DELETE", "/auth/sessions", nil, issue("*"), "")
	}
}

type fixedLengthIssuer struct{ JWTIssuer }

func (fixedLengthIssuer) AccessToken(context.Context, TokenContext, *jwt.Token) (string, error) {
	return string(make([]byte, 16384)), nil
}
func TestIssuerSizeBoundary(t *testing.T) {
	s := Server{issuer: fixedLengthIssuer{}}
	if raw, err := s.signToken(t.Context(), TokenContext{}, nil); err != nil || len(raw) != 16384 {
		t.Fatal("exact token size rejected", err)
	}
}
