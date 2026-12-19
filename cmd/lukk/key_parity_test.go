package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stsepelin/lukk-go"
)

func TestAsymmetricKeySettings(t *testing.T) {
	for _, algorithm := range []string{"ES256", "RS256"} {
		t.Run(algorithm, func(t *testing.T) {
			t.Setenv("LUKK_ALGORITHM", algorithm)
			t.Setenv("LUKK_PUBLIC_KEY", "")
			t.Setenv("LUKK_PRIVATE_KEY", "")
			t.Setenv("LUKK_ACTIVE_KID", "2024")
			if _, err := configuration(); err == nil || !strings.Contains(err.Error(), "LUKK_PRIVATE_KEY is required") {
				t.Fatal("missing private key reported as a file error", err)
			}
			path := filepath.Join(t.TempDir(), "private.pem")
			t.Setenv("LUKK_PRIVATE_KEY", "@"+path)
			if _, err := configuration(); err == nil || !strings.Contains(err.Error(), "cannot read LUKK_PRIVATE_KEY") || strings.Contains(err.Error(), path) {
				t.Fatal("unreadable file diagnostic")
			}
			pair, err := lukk.GenerateKeys(algorithm, "2024")
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(path, []byte(pair), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := configuration()
			if err != nil || cfg.KeyID != "2024" {
				t.Fatal("numeric key ID", err)
			}
			t.Setenv("LUKK_ACTIVE_KID", "")
			if _, err := configuration(); err == nil || !strings.Contains(err.Error(), "LUKK_ACTIVE_KID") {
				t.Fatal("empty active key ID accepted", err)
			}
			t.Setenv("LUKK_ALGORITHM", "HS256")
			if _, err = configuration(); err != nil {
				t.Fatal("required asymmetric settings on symmetric signer", err)
			}
		})
	}
}
