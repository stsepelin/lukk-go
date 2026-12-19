//go:build integration

package lukk

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"math/big"

	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestSQLiteRejectsEmbeddedNUL(t *testing.T) {
	if pool, err := Open("auth.sqlite\x00other"); err == nil {
		pool.Close()
		t.Fatal("accepted ambiguous SQLite filename")
	}
}

func TestSigningAndVerificationSettings(t *testing.T) {
	t.Parallel()
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	wrong := &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}
	for _, change := range []func(*Config){
		func(c *Config) { c.SigningKey = &ecdsa.PrivateKey{PublicKey: ec.PublicKey, D: new(big.Int)} },
		func(c *Config) { c.SigningKey = &ecdsa.PrivateKey{PublicKey: ec.PublicKey, D: big.NewInt(1)} },
		func(c *Config) { c.SigningKey = rsaKey; c.Algorithm = "ES256" },
		func(c *Config) { c.CookieMode = true; c.BodyMode = true },
		func(c *Config) { c.CookieName = "__Host-bad cookie" },
		func(c *Config) { c.MFAMaxAge = -1 },
		func(c *Config) { c.EncryptionKey = make([]byte, 16) },
		func(c *Config) { keyConfig(c); c.RPID = "%" },
	} {
		c := testConfig()
		c.KeyID = "id"
		change(&c)
		if _, err := configure(c); err == nil {
			t.Error("accepted invalid authentication settings")
		}
	}
	c := testConfig()
	c.Ceremony = failingCeremony{}
	c.EncryptionKey = []byte(secret()[:32])
	if s, err := configure(c); err != nil || s.wa != c.Ceremony {
		t.Fatal("custom ceremony", err)
	}
	for _, tc := range []struct {
		audience, kid string
		key           *ecdsa.PublicKey
	}{
		{"", "id", &ec.PublicKey}, {", ,0", "id", &ec.PublicKey}, {"api", "", &ec.PublicKey}, {"api", "id", wrong},
	} {
		if _, err := NewVerifierWithConfig(VerifierConfig{Issuer: "test", Audience: tc.audience, Keys: map[string]any{tc.kid: tc.key}, Denylist: &sharedRevocations{}}); err == nil {
			t.Fatal("accepted invalid verification settings", tc)
		}
	}
}

func TestMalformedClaimTypes(t *testing.T) {
	t.Parallel()
	var c claims
	for _, input := range []string{"[]", `{"exp":[]}`, `{"jti":1e9999}`} {
		if err := json.Unmarshal([]byte(input), &c); err == nil {
			t.Fatal(input)
		}
	}
	if err := json.Unmarshal([]byte(`{"fid":-0}`), &c); err != nil || c.Family != "0" {
		t.Fatal(c, err)
	}
	if c.decodeGrants(json.RawMessage(`"unfinished`), nil) == nil || c.decodeGrants(nil, json.RawMessage("[")) == nil {
		t.Fatal("accepted incomplete claim")
	}
}

func TestInvalidMintInputsRollback(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t, func(c *Config) { c.TokenIssuer = JWTIssuer{SigningKey: c.SigningKey} })
	f.register(t)
	for _, extra := range []object{{"scope": true}, {"scope": "bad,permission"}, {"claim": func() {}}, {"large": strings.Repeat("x", 17000)}} {
		f.cfg.Hooks.TokenClaimsUsing = func(context.Context, TokenContext) (map[string]any, error) { return extra, nil }
		if pair, err := f.StartSession(ctx, 1, nil); err == nil || pair.AccessToken != "" {
			t.Fatal("invalid claim accepted", err)
		}
	}
	f.cfg.Hooks.TokenClaimsUsing = nil
	f.cfg.Hooks.AbilitiesUsing = func(context.Context, TokenContext) ([]string, error) { return []string{"bad ability"}, nil }
	if _, err := f.StartSession(ctx, 1, nil); err == nil {
		t.Fatal("invalid grant accepted")
	}
	var n int
	if err := f.row(ctx, "SELECT COUNT(*) FROM lukk_families").Scan(&n); err != nil || n != 1 {
		t.Fatal("leaked family", n, err)
	}
}

func TestRevocationFailuresPropagate(t *testing.T) {
	ctx := t.Context()
	d := &sharedRevocations{}
	f, fault := faultFixture(t, func(c *Config) { c.Denylist = d })
	token, _ := f.register(t)
	c, err := f.Verify(ctx, token)
	if err != nil || c == nil {
		t.Fatal(err)
	}
	if denied, err := f.Revoked(ctx, "jti", "other"); denied || err != nil {
		t.Fatal(err)
	}
	if err := f.RevokeSession(ctx, ""); err != nil {
		t.Fatal(err)
	}
	d.readErr = errInjectedIO
	if _, err := f.Revoked(ctx, c.ID, c.Family); !errors.Is(err, errInjectedIO) {
		t.Fatal(err)
	}
	d.readErr = nil
	fault.remaining = 1
	if _, err := f.Revoked(ctx, c.ID, c.Family); !errors.Is(err, errInjectedIO) {
		t.Fatal(err)
	}
	fault.remaining = 1
	if err := f.RevokeSession(ctx, c.Family); !errors.Is(err, errInjectedIO) {
		t.Fatal(err)
	}
	d.writeErr = errInjectedIO
	if err := f.RevokeSession(ctx, c.Family); !errors.Is(err, errInjectedIO) {
		t.Fatal(err)
	}
	f.cfg.TokenVerifier = verifyFunc(func(context.Context, string) (*AccessClaims, error) { return nil, errInjectedIO })
	if err := f.RevokeAccess(ctx, token); !errors.Is(err, errInjectedIO) {
		t.Fatal(err)
	}
	c.IssuedAt = jwt.NewNumericDate(time.Unix(-1, 0))
	f.cfg.TokenVerifier = verifyFunc(func(context.Context, string) (*AccessClaims, error) { return c, nil })
	if got, err := f.Verify(ctx, token); err != nil || got != nil {
		t.Fatal("invalid iat", err)
	}
}

func TestGuardOwnsSecretBuffers(t *testing.T) {
	key := []byte(secret())
	encrypted := []byte(secret()[:32])
	origins := []string{"https://example.test"}
	f := setup(t, func(c *Config) {
		c.SigningKey, c.EncryptionKey, c.RPID, c.Origins = key, encrypted, "example.test", origins
	})
	access, _ := f.register(t)
	clear(key)
	clear(encrypted)
	origins[0] = "https://changed.example"
	if p, err := f.ClaimSession(t.Context(), access); err != nil || p == nil || f.verify(access) == nil {
		t.Fatal("caller mutation changed signing material", err)
	}
	if f.cfg.Origins[0] != "https://example.test" || string(f.cfg.EncryptionKey) == string(encrypted) {
		t.Fatal("server retained mutable host settings")
	}
	c := testConfig()
	c.EmailVerification, c.AuthURL = true, "https://example.test/auth"
	c.Notify = func(context.Context, string, string, string) error { return nil }
	c.EncryptionKey = []byte(secret()[:32])
	c.URLKey = string(c.EncryptionKey)
	if _, err := configure(c); err == nil {
		t.Fatal("shared encryption and verification secrets accepted")
	}
}

func TestVerifierPublicKeyBoundaries(t *testing.T) {
	t.Parallel()
	modulus := new(big.Int).Lsh(big.NewInt(1), 2047)
	for name, key := range map[string]*rsa.PublicKey{
		"nil":              nil,
		"missing modulus":  {E: 3},
		"negative modulus": {N: new(big.Int).Neg(modulus), E: 3},
		"short modulus":    {N: new(big.Int).Rsh(modulus, 1), E: 3},
		"unit exponent":    {N: modulus, E: 1},
		"even exponent":    {N: modulus, E: 4},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := publicMethod(key, "RS256"); err == nil {
				t.Fatal("invalid public key accepted")
			}
		})
	}
	cfg := VerifierConfig{Issuer: "test", Audience: "api", Keys: map[string]any{"edge": &rsa.PublicKey{N: modulus, E: 3}}, Leeway: 300 * time.Second, Denylist: &sharedRevocations{}}
	if _, err := NewVerifierWithConfig(cfg); err != nil {
		t.Fatal(err)
	}
}
