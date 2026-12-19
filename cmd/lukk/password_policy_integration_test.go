//go:build integration

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stsepelin/lukk-go"
)

func TestStandaloneNewPasswordActions(t *testing.T) {
	standaloneCLI(t)
	path := filepath.Join(t.TempDir(), "list")
	if err := os.WriteFile(path, []byte("a common password\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LUKK_FEAT_REGISTRATION", "true")
	t.Setenv("LUKK_PASSWORD_BLOCKLIST_FILE", path)
	cfg, err := configuration()
	if err != nil {
		t.Fatal(err)
	}
	cfg.PasswordCost = 4
	cfg.PasswordReset = true
	cfg.ResetURL = "https://example.test/reset"
	cfg.Notify = func(context.Context, string, string, string) error { return nil }
	ctx := t.Context()
	pool, err := lukk.Connect("sqlite::memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := lukk.MigrateDatabase(ctx, pool); err != nil {
		t.Fatal(err)
	}
	newServer := func(c lukk.Config) *lukk.Server {
		t.Helper()
		s, err := lukk.NewWithDatabase(pool, c)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	server := newServer(cfg)
	const email = "ada@example.test"
	const old = "old password"
	register := func(s *lukk.Server, value string) error {
		_, err := s.Register(ctx, "client", lukk.Registration{Name: "Ada", Email: email, Password: value, PasswordConfirmation: value})
		return err
	}
	expect := func(err error, fragment string) {
		t.Helper()
		var refusal *lukk.AuthError
		if !errors.As(err, &refusal) || refusal.StatusCode() != 422 || !strings.Contains(refusal.Fields["password"], fragment) {
			t.Fatal("expected a password refusal", fragment, err)
		}
	}
	// 15 code points before normalization, 14 afterwards.
	expect(register(server, strings.Repeat("x", 13)+"e\u0301"), "15")
	const blocked = "ａ common password"
	expect(register(server, blocked), "blocklist")
	legacy := cfg
	legacy.PasswordPolicy = nil
	if err := register(newServer(legacy), old); err != nil {
		t.Fatal(err)
	}
	login, err := server.Attempt(ctx, "client", email, old)
	if err != nil || login.Pair == nil {
		t.Fatal("new policy blocked an existing account", err)
	}
	change := func(value string) error {
		return server.ChangePassword(ctx, "client", login.Pair.AccessToken, lukk.PasswordChange{
			CurrentPassword: old, Password: value, PasswordConfirmation: value,
		})
	}
	expect(change(blocked), "blocklist")
	expect(server.ResetPassword(ctx, "client", lukk.PasswordReset{
		Email: email, Token: "synthetic", Password: blocked, PasswordConfirmation: blocked,
	}), "blocklist")
	if err := change("a unique replacement"); err != nil {
		t.Fatal(err)
	}
}
