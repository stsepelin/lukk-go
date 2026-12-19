//go:build integration && conformance

package lukk

import (
	"os/exec"
	"strings"
	"testing"
)

// Use the runtimes' actual default parameters and a password that exceeds
// bcrypt's input limit. Keep the synthetic password and hashes off argv.
func TestPHPArgon2idConformance(t *testing.T) {
	ctx := t.Context()
	cfg := testConfig()
	cfg.PasswordCost = 0
	s, err := configure(cfg)
	if err != nil {
		t.Fatal(err)
	}
	password := strings.Repeat("pässword", 11)
	generated, err := s.makePassword(ctx, password)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "php", "-r", `
        $password = rtrim(fgets(STDIN),"\n");
        $hash = stream_get_contents(STDIN);
        if (!password_verify($password, $hash) || password_verify($password.'x', $hash)) exit(1);
        echo password_hash($password,PASSWORD_ARGON2ID);
    `)
	cmd.Stdin = strings.NewReader(password + "\n" + generated)
	encoded, err := cmd.Output()
	if err != nil {
		t.Fatal("PHP could not verify the Go Argon2id hash", err)
	}
	if !passwordChecker(ctx)(password, string(encoded)) || passwordChecker(ctx)(password+"x", string(encoded)) {
		t.Fatal("Go could not verify PHP Argon2id credentials")
	}
}
