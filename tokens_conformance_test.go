//go:build integration && conformance

package lukk

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os/exec"
	"reflect"
	"testing"
	"time"
)

func TestPHPTokenConformance(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, alg := range []string{"HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		t.Run(alg, func(t *testing.T) {
			cfg := testConfig()
			cfg.Algorithm, cfg.KeyID = alg, "123"
			denies := &sharedRevocations{tokens: map[string]time.Time{}, families: map[string]time.Time{}}
			cfg.Denylist = denies
			source := object{"algorithm": alg, "issuer": cfg.Issuer, "audience": []string{cfg.Audience}, "access_ttl": 900}
			if alg == "HS256" {
				cfg.Audience = ", public, ,0"
				source["audience"] = []string{"", "public", "", "0"}
			}
			if alg == "RS384" {
				cfg.Audience = "public, reports"
				source["audience"] = []string{"public", "reports"}
			}
			if alg[:2] == "HS" {
				value := secret() + secret()
				cfg.SigningKey = []byte(value)
				source["secret"] = value
			} else {
				var key crypto.Signer = rsaKey
				if alg[:2] == "ML" {
					generated, err := generateSigningKey(alg)
					if err != nil {
						t.Fatal(err)
					}
					key = generated
				}
				if alg[:2] == "ES" {
					curve := map[string]elliptic.Curve{"ES256": elliptic.P256(), "ES384": elliptic.P384(), "ES512": elliptic.P521()}[alg]
					ec, err := ecdsa.GenerateKey(curve, rand.Reader)
					if err != nil {
						t.Fatal(err)
					}
					key = ec
				}
				cfg.SigningKey = key
				priv, err := x509.MarshalPKCS8PrivateKey(key)
				if err != nil {
					t.Fatal(err)
				}
				pub, err := x509.MarshalPKIXPublicKey(key.Public())
				if err != nil {
					t.Fatal(err)
				}
				source["keys"] = object{"active": cfg.KeyID, "private": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv})), "public": object{cfg.KeyID: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}))}}
			}
			f := setup(t, func(c *Config) { *c = cfg })
			f.register(t)
			pair, err := f.StartSessionWith(t.Context(), 1, SessionOptions{Abilities: []string{"orders.read"}, Methods: []string{"pwd"}, Claims: object{"tenant": "shop"}})
			if err != nil {
				t.Fatal(err)
			}
			original := f.verify(pair.AccessToken)
			if original == nil {
				t.Fatal("missing minted claims")
			}
			input, err := json.Marshal(object{"config": source, "token": pair.AccessToken, "family": original.Family})
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), "php", "-d", "display_errors=stderr", "testdata/php-tokens.php")
			cmd.Stdin = bytes.NewReader(input)
			output, err := cmd.Output()
			if err != nil {
				t.Fatal("PHP token comparison failed", err)
			}
			var result struct {
				JWKS                         object
				Token, External, Independent string
			}
			if err := json.Unmarshal(output, &result); err != nil {
				t.Fatal("invalid PHP result", err)
			}
			if jwks := f.call(t, 200, "GET", "/auth/jwks", nil, "", ""); !reflect.DeepEqual(jwks, result.JWKS) {
				t.Fatal("Go public key set differs from PHP")
			}
			if alg == "ES512" {
				return
			}
			p, err := f.ClaimSession(t.Context(), result.Token)
			if err != nil || p == nil || p.FamilyID != original.Family || !p.Pinned || !p.Can("orders.read") || string(p.VerifiedClaims().Extra["tenant"]) != `"shop"` {
				t.Fatal("Go did not authenticate PHP token in the shared family", err)
			}
			remote, err := f.ClaimSession(t.Context(), result.Independent)
			if err != nil || remote == nil || remote.FamilyID == original.Family || !remote.Can("orders.read") {
				t.Fatal("PHP-issued UUID family did not authenticate", err)
			}
			if err := f.EndSession(t.Context(), result.Independent, nil, "client"); err != nil {
				t.Fatal(err)
			}
			if token, err := f.Verify(t.Context(), result.Independent); err != nil || token != nil {
				t.Fatal("PHP-issued UUID survived logout", err)
			}
			f.call(t, 200, "GET", "/user", nil, pair.AccessToken, "")
			cfg.Audience = "7"
			server, err := NewWithDatabase(f.db, cfg)
			if err != nil {
				t.Fatal(err)
			}
			ctx := t.Context()
			if c, err := server.verifyAccess(ctx, result.External, false); err != nil || c == nil || c.ID != "9007199254740993" || c.Family != "4242" {
				t.Fatal("incorrect numeric IDs from PHP", err)
			}
			if err := server.EndSession(ctx, result.External, nil, "caller"); err != nil {
				t.Fatal(err)
			}
			if c, err := server.verifyAccess(ctx, result.External, false); err != nil || c != nil || denies.families["4242"].IsZero() {
				t.Fatal("PHP token remained live after logout", err)
			}
		})
	}
}
