package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.laravel.com/validation"
)

func TestNewPasswordPolicy(t *testing.T) {
	t.Setenv("LUKK_PASSWORD_BLOCKLIST_FILE", "")
	cfg, err := configuration()
	if err != nil || cfg.PasswordPolicy == nil {
		t.Fatal("missing standalone password policy", err)
	}
	for length, accepted := range map[int]bool{14: false, 15: true, 64: true} {
		value := strings.Repeat("ø", length)
		if (cfg.PasswordPolicy.Validate(t.Context(), validation.Field{Value: value}) == nil) != accepted {
			t.Fatalf("unexpected result for %d code points", length)
		}
	}
	path := filepath.Join(t.TempDir(), "list")
	t.Setenv("LUKK_PASSWORD_BLOCKLIST_FILE", path)
	for _, contents := range []string{"", "\n\r\n", "valid line\n\xff", strings.Repeat("x", 65537)} {
		if contents != "" {
			if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := configuration(); err == nil || !strings.Contains(err.Error(), "LUKK_PASSWORD_BLOCKLIST_FILE") || strings.Contains(err.Error(), path) {
			t.Fatal("missing or malformed blocklist should fail startup with a safe diagnostic")
		}
	}
	if err := os.WriteFile(path, []byte("Ａ common password\r\n\n leading space matters "), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = configuration()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	for value, accepted := range map[string]bool{
		"A common password": false, " leading space matters ": false,
		"leading space matters": true, "A common password with more": true,
		"short": false,
	} {
		err := cfg.PasswordPolicy.Validate(t.Context(), validation.Field{Value: value})
		if (err == nil) != accepted {
			t.Fatal("incorrect whole-password match")
		}
	}
}
