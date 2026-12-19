package main

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stsepelin/lukk-go"
	"github.com/stsepelin/lukk-go/internal/settings"
	"github.com/youmark/pkcs8"
)

func TestSigningKeySources(t *testing.T) {
	for _, algo := range []string{"ES256", "RS256"} {
		t.Run(algo, func(t *testing.T) {
			pair := func() (string, string) {
				t.Helper()
				data, err := lukk.GenerateKeys(algo, "active")
				if err != nil {
					t.Fatal(err)
				}
				block, public := pem.Decode([]byte(data))
				return string(pem.EncodeToMemory(block)), string(public)
			}
			private, public := pair()
			t.Setenv("LUKK_KEY_PASSPHRASE", "")
			t.Setenv("LUKK_PRIVATE_KEY", private)
			t.Setenv("LUKK_PUBLIC_KEY", public)
			if _, err := signingKey(algo); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "public.pem")
			if err := os.WriteFile(path, []byte(public), 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("LUKK_PUBLIC_KEY", path)
			if _, err := signingKey(algo); err != nil {
				t.Fatal(err)
			}
			_, other := pair()
			t.Setenv("LUKK_PUBLIC_KEY", other)
			if _, err := signingKey(algo); err == nil {
				t.Fatal("mismatched public key")
			}
			t.Setenv("LUKK_PRIVATE_KEY", "secret-material")
			if _, err := signingKey(algo); err == nil || strings.Contains(err.Error(), "secret-material") {
				t.Fatal("invalid key or disclosure")
			}
		})
	}
}

func TestTimeboxSettings(t *testing.T) {
	t.Setenv("LUKK_LOGIN_TIMEBOX_MICROS", "0")
	t.Setenv("LUKK_RESET_TIMEBOX_MICROS", "175000")
	cfg, err := configuration()
	if err != nil || !cfg.NoLoginTimebox || cfg.NoResetTimebox || cfg.ResetTimebox != 175*time.Millisecond {
		t.Fatal("timebox settings", err)
	}
	for _, value := range []string{"-1", "9223372036854776", "abc"} {
		t.Setenv("LUKK_LOGIN_TIMEBOX_MICROS", value)
		if _, err := configuration(); err == nil {
			t.Fatal("invalid timebox accepted")
		}
	}
}

func TestEncryptedSigningKeys(t *testing.T) {
	for _, algo := range []string{"ES256", "RS256"} {
		t.Run(algo, func(t *testing.T) {
			pair, err := lukk.GenerateKeys(algo, "active")
			if err != nil {
				t.Fatal(err)
			}
			block, public := pem.Decode([]byte(pair))
			key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			const pass = " test passphrase "
			der, err := pkcs8.MarshalPrivateKey(key, []byte(pass), nil)
			if err != nil {
				t.Fatal(err)
			}
			private := pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: der})
			dir := t.TempDir()
			for name, data := range map[string][]byte{"private.pem": private, "public.pem": public} {
				if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("LUKK_KEY_PASSPHRASE", pass)
			for _, prefix := range []string{"", "@"} {
				t.Setenv("LUKK_PRIVATE_KEY", prefix+filepath.Join(dir, "private.pem"))
				t.Setenv("LUKK_PUBLIC_KEY", prefix+filepath.Join(dir, "public.pem"))
				if _, err := signingKey(algo); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("LUKK_PRIVATE_KEY", string(private))
			t.Setenv("LUKK_PUBLIC_KEY", "")
			if _, err := signingKey(algo); err != nil {
				t.Fatal(err)
			}
			other := map[string]string{"ES256": "RS256", "RS256": "ES256"}[algo]
			if _, err := signingKey(other); err == nil {
				t.Fatal("accepted wrong signing algorithm")
			}
			for _, incorrect := range []string{"", strings.TrimSpace(pass)} {
				t.Setenv("LUKK_KEY_PASSPHRASE", incorrect)
				if _, err := signingKey(algo); err == nil || strings.Contains(err.Error(), "test passphrase") || strings.Contains(err.Error(), "-----BEGIN") {
					t.Fatal("invalid passphrase handling")
				}
			}
			t.Setenv("LUKK_KEY_PASSPHRASE", pass)
			t.Setenv("LUKK_PRIVATE_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: der[:len(der)-1]})))
			if _, err := signingKey(algo); err == nil {
				t.Fatal("accepted truncated encrypted key")
			}
		})
	}
}

func TestMalformedKeySources(t *testing.T) {
	t.Setenv("LUKK_PRIVATE_KEY", "-----BEGIN PRIVATE KEY-----\nmalformed\n-----END PRIVATE KEY-----")
	if _, err := signingKey("ES256"); err == nil || !strings.Contains(err.Error(), "LUKK_PRIVATE_KEY") {
		t.Fatal("malformed private key accepted", err)
	}
	pair, err := lukk.GenerateKeys("ES256", "app")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("LUKK_PRIVATE_KEY", pair)
	t.Setenv("LUKK_PUBLIC_KEY", filepath.Join(t.TempDir(), "missing"))
	if _, err := signingKey("ES256"); err == nil || !strings.Contains(err.Error(), "LUKK_PUBLIC_KEY") {
		t.Fatal("missing public key ignored", err)
	}
}

func TestEncryptedKeyInvalidBlockLength(t *testing.T) {
	pair, err := lukk.GenerateKeys("ES256", "app")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(pair))
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	const passphrase = "fixture"
	data, err := pkcs8.MarshalPrivateKey(key, []byte(passphrase), nil)
	if err != nil {
		t.Fatal(err)
	}
	// Keep the ASN.1 envelope intact while making the CBC data unaligned.
	var envelope struct {
		Algorithm  pkix.AlgorithmIdentifier
		Ciphertext []byte
	}
	if _, err = asn1.Unmarshal(data, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.Ciphertext = append(envelope.Ciphertext, 0)
	malformed, err := asn1.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("LUKK_PRIVATE_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: malformed})))
	t.Setenv("LUKK_KEY_PASSPHRASE", passphrase)
	if key, err := signingKey("ES256"); key != nil || !errors.Is(err, settings.ErrEncryptedKey) {
		t.Fatal("invalid encrypted key did not fail safely", err)
	}
}
