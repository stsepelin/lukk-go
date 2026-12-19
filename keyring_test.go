package lukk

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func publicPEM(t *testing.T, signer crypto.Signer) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func TestPublicKeyRing(t *testing.T) {
	t.Parallel()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ec := func(curve elliptic.Curve) *ecdsa.PrivateKey {
		t.Helper()
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	current, old := ec(elliptic.P256()), ec(elliptic.P256())
	path := filepath.Join(t.TempDir(), "current.pem")
	if err := os.WriteFile(path, []byte(publicPEM(t, current)), 0600); err != nil {
		t.Fatal(err)
	}
	sources := map[string]string{"new": "@" + path, "old": publicPEM(t, old), "blank": "", "absent": path + ".missing"}
	cfg := Config{SigningKey: current}
	if err = cfg.SetPublicKeys("new", sources); err != nil || cfg.KeyID != "new" || len(cfg.Previous) != 1 || !old.PublicKey.Equal(cfg.Previous["old"]) {
		t.Fatal("failed to load EC key set", err)
	}
	for _, tc := range []struct {
		name, id string
		signer   any
		src      map[string]string
	}{
		{"no active ID", "", current, sources},
		{"mismatched active", "old", current, sources},
		{"missing active", "absent", current, sources},
		{"bad source", "new", current, map[string]string{"new": "-----BEGIN PUBLIC KEY-----"}},
		{"bad id", "new", current, map[string]string{"": publicPEM(t, old)}},
		{"wrong curve", "new", current, map[string]string{"new": publicPEM(t, ec(elliptic.P384()))}},
		{"nil signer", "new", (*rsa.PrivateKey)(nil), sources},
		{"HMAC", "new", []byte("symmetric"), sources},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := cfg
			c.SigningKey = tc.signer
			if err := c.SetPublicKeys(tc.id, tc.src); err == nil || c.KeyID != "new" || !old.PublicKey.Equal(c.Previous["old"]) {
				t.Fatal("invalid configuration replaced prior keys")
			}
		})
	}
	cfg.SigningKey = rsaKey
	if err = cfg.SetPublicKeys("0", map[string]string{"0": publicPEM(t, rsaKey)}); err != nil || len(cfg.Previous) != 0 || cfg.KeyID != "0" {
		t.Fatal("RSA key rotation", err)
	}
}
