package lukk

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stsepelin/lukk-go/internal/settings"
	"github.com/youmark/pkcs8"
)

func TestMLDSAKeys(t *testing.T) {
	t.Parallel()
	for _, p := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		alg := p.String()
		t.Run(alg, func(t *testing.T) {
			text, err := GenerateKeys(strings.ToLower(alg), "current")
			if err != nil {
				t.Fatal(err)
			}
			_, pub := pem.Decode([]byte(text))
			env := map[string]string{"LUKK_PRIVATE_KEY": text, "LUKK_PUBLIC_KEY": string(pub)}
			lookup := func(name string) (string, bool) { v, ok := env[name]; return v, ok }
			value, err := settings.SigningKey(alg, lookup)
			if err != nil {
				t.Fatal(err)
			}
			sk := value.(*mldsa.PrivateKey)
			if sk.PublicKey().Parameters() != p {
				t.Fatal("wrong parameter set")
			}
			old, err := mldsa.GenerateKey(p)
			if err != nil {
				t.Fatal(err)
			}
			cfg := Config{Issuer: "https://issuer.test", Audience: "api", PasswordCost: 4}
			cfg.SigningKey, cfg.Algorithm = sk, alg
			if err := cfg.SetPublicKeys("current", map[string]string{"current": string(pub), "old": publicPEM(t, old)}); err != nil {
				t.Fatal(err)
			}
			server, err := configure(cfg)
			if err != nil {
				t.Fatal(err)
			}
			keys := publicKeySet(alg, server.keys)
			if len(keys) != 2 || len(keys[0]) != 5 || keys[0]["kty"] != "AKP" || keys[0]["pub"] != base64.RawURLEncoding.EncodeToString(sk.PublicKey().Bytes()) {
				t.Fatal("incorrect public key set")
			}
			method := jwt.GetSigningMethod(alg)
			sig, err := method.Sign("header.payload", sk)
			if err != nil || len(sig) != p.SignatureSize() || method.Verify("header.payload", sig, sk.PublicKey()) != nil {
				t.Fatal("invalid ML-DSA signature", err)
			}
			if method.Verify("other.payload", sig, sk.PublicKey()) == nil || method.Verify("header.payload", sig, old.PublicKey()) == nil || method.Verify("", sig, sk) == nil {
				t.Fatal("unexpected acceptance")
			}
			if _, err := method.Sign("", sk.PublicKey()); err == nil {
				t.Fatal("wrong signer accepted")
			}
			if _, err := publicMethod(sk.PublicKey(), "ES384"); err == nil {
				t.Fatal("unrelated method accepted")
			}
			enc, err := pkcs8.MarshalPrivateKey(sk, []byte("test password"), nil)
			if err != nil {
				t.Fatal(err)
			}
			env["LUKK_KEY_PASSPHRASE"] = "test password"
			env["LUKK_PRIVATE_KEY"] = string(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: enc}))
			if got, err := settings.SigningKey(alg, lookup); err != nil || !sk.Equal(got) {
				t.Fatal("encrypted seed did not round trip", err)
			}
		})
	}
}

func TestMLDSAKeyRejections(t *testing.T) {
	t.Parallel()
	cfg := Config{Issuer: "https://issuer.test", Audience: "api", PasswordCost: 4}
	cfg.SigningKey = new(mldsa.PrivateKey)
	if _, err := configure(cfg); err == nil {
		t.Fatal("uninitialized signing key accepted")
	}
	if _, err := publicMethod(new(mldsa.PublicKey), ""); err == nil {
		t.Fatal("uninitialized verification key accepted")
	}
	other, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	pub := publicPEM(t, other)
	priv, err := encodeKeyPair(other, other.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"-----BEGIN INVALID-----", priv, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("malformed")}))} {
		if _, err := settings.SigningKey("ML-DSA-44", func(name string) (string, bool) { return value, name == "LUKK_PRIVATE_KEY" }); err == nil {
			t.Fatal("invalid seed accepted")
		}
	}
	for _, value := range []string{"invalid", pub} {
		if _, err := settings.MLDSAPublic([]byte(value), "ML-DSA-44"); err == nil {
			t.Fatal("invalid public key accepted")
		}
	}
}

func TestMLDSARejectsUninitializedKeys(t *testing.T) {
	t.Parallel()
	method := mlDSAMethod{mldsa.MLDSA44()}
	for _, key := range []any{nil, (*mldsa.PrivateKey)(nil), new(mldsa.PrivateKey)} {
		if _, err := method.Sign("message", key); err != jwt.ErrInvalidKey {
			t.Fatal("invalid signing key", err)
		}
	}
	for _, key := range []any{nil, (*mldsa.PublicKey)(nil), new(mldsa.PublicKey)} {
		if err := method.Verify("message", nil, key); err != jwt.ErrInvalidKey {
			t.Fatal("invalid verification key", err)
		}
	}
}
