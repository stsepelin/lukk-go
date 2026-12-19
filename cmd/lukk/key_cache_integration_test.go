//go:build integration

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stsepelin/lukk-go"
	"github.com/youmark/pkcs8"
)

// PHP KeyRing memoizes the first read. The standalone Go server loads
// signing and verification material during configuration instead.
func TestConfiguredSigningKeysSurviveUnmount(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// An all-digit passphrase must be read as a string, without coercion.
	pass := strconv.Itoa(12345)
	encrypted, err := pkcs8.MarshalPrivateKey(key, []byte(pass), nil)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name, kind string, der []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	privatePath := write("private.pem", "ENCRYPTED PRIVATE KEY", encrypted)
	publicPath := write("public.pem", "PUBLIC KEY", public)
	t.Setenv("LUKK_ACTIVE_KID", "2024")
	t.Setenv("LUKK_ALGORITHM", "ES256")
	t.Setenv("LUKK_PRIVATE_KEY", privatePath)
	t.Setenv("LUKK_PUBLIC_KEY", "@"+publicPath)
	t.Setenv("LUKK_KEY_PASSPHRASE", pass)
	cfg, err := configuration()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Registration, cfg.PasswordCost = true, 4
	ctx := t.Context()
	d, err := lukk.Connect("sqlite::memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err = lukk.MigrateDatabase(ctx, d); err != nil {
		t.Fatal(err)
	}
	s, err := lukk.NewWithDatabase(d, cfg)
	if err != nil {
		t.Fatal(err)
	}
	result, err := s.Register(ctx, "client", lukk.Registration{Name: "Ada", Email: "ada@example.test", Password: "a longer test password", PasswordConfirmation: "a longer test password"})
	if err != nil || result.Pair == nil {
		t.Fatal("registration", err)
	}
	for _, path := range []string{privatePath, publicPath} {
		if err := os.Rename(path, path+".offline"); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("LUKK_KEY_PASSPHRASE", "")
	if claims, err := s.Verify(ctx, result.Pair.AccessToken); err != nil || claims == nil || claims.Subject != "1" {
		t.Fatal("verification reread its configured public key", err)
	}
	pair, err := s.StartSession(ctx, 1, nil)
	if err != nil {
		t.Fatal("signing failed after unmount", err)
	}
	if claims, err := s.Verify(ctx, pair.AccessToken); err != nil || claims == nil || claims.Subject != "1" {
		t.Fatal("second token did not verify", err)
	}
}
