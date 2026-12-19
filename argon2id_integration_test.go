//go:build integration

package lukk

import (
	"context"
	"net/url"
	"strings"
	"testing"
)

func argonConfig(c *Config) {
	c.PasswordCost = 0
	c.Argon2id = Argon2idOptions{Memory: 19456, Time: 2}
	c.NoLoginTimebox, c.NoResetTimebox = true, true
}

func TestArgon2idCredentials(t *testing.T) {
	var reset *url.URL
	f := setup(t, func(c *Config) {
		argonConfig(c)
		c.PasswordReset = true
		c.ResetURL = c.Issuer + "/reset"
		c.Notify = func(_ context.Context, _, _, link string) error {
			var err error
			reset, err = url.Parse(link)
			return err
		}
	})
	ctx := t.Context()
	const email = "user@example.com"
	long := strings.Repeat("x", 72)
	registered, err := f.Register(ctx, "client", Registration{Name: "User", Email: email, Password: long + "１", PasswordConfirmation: long + "１"})
	if err != nil || registered.Pair == nil {
		t.Fatal("registration rejected a long password", err)
	}
	access := registered.Pair.AccessToken
	_, err = f.Attempt(ctx, "client", email, long+"2")
	requireRefusal(t, err, 422, "email")
	if _, err = f.Attempt(ctx, "client", email, long+"1"); err != nil {
		t.Fatal(err)
	}
	if proof, e := f.ConfirmPassword(ctx, "client", access, long+"１"); e != nil || proof == "" {
		t.Fatal("normalized step-up failed", e)
	}
	if err = f.ChangePassword(ctx, "client", access, PasswordChange{long + "1", long + "2", long + "2"}); err != nil {
		t.Fatal(err)
	}
	if _, err = f.Attempt(ctx, "client", email, long+"2"); err != nil {
		t.Fatal(err)
	}
	if err = f.SendResetLink(ctx, "client", email); err != nil || reset == nil {
		t.Fatal("missing password reset", err)
	}
	if err = f.ResetPassword(ctx, "client", PasswordReset{email, reset.Query().Get("token"), long + "3", long + "3"}); err != nil {
		t.Fatal(err)
	}
	if _, err = f.Attempt(ctx, "client", email, long+"3"); err != nil {
		t.Fatal(err)
	}
	if _, err = f.Attempt(ctx, "client", "missing@example.com", long+"3"); err == nil {
		t.Fatal("unknown account accepted")
	}
}

func TestArgon2idUpgrade(t *testing.T) {
	f := setup(t, argonConfig)
	ctx := t.Context()
	f.register(t)
	put := func(encoded string) {
		if _, err := f.db.Exec(ctx, "UPDATE lukk_users SET password=? WHERE id=1", []byte(encoded)); err != nil {
			t.Fatal(err)
		}
	}
	get := func() string {
		u, err := f.cfg.Users.FindByID(f.db.Context(ctx), 1)
		if err != nil {
			t.Fatal(err)
		}
		return string(u.Password)
	}
	login := func(value string) {
		if _, err := f.Attempt(ctx, "client", "user@example.com", value); err != nil {
			t.Fatal(err)
		}
	}
	legacy := phpHash(t, "password")
	put(legacy)
	login("password")
	if get() != legacy {
		t.Fatal("bcrypt migration should require opt-in")
	}
	f.cfg.MigrateBcrypt = true
	f.cfg.RehashOnLogin = new(false)
	login("password")
	if get() != legacy {
		t.Fatal("disabled rehash ignored")
	}
	f.cfg.RehashOnLogin = nil
	if _, err := f.Attempt(ctx, "client", "user@example.com", "wrong"); err == nil || get() != legacy {
		t.Fatal("failed login rewrote credential")
	}
	login("ｐassword")
	if h := get(); !strings.HasPrefix(h, "$argon2id$") || !passwordChecker(ctx)("password", h) {
		t.Fatal("failed to upgrade bcrypt")
	}
	put(legacyArgon)
	login("lukk test")
	upgraded := get()
	if h, ok := parseArgon2id(upgraded); !ok || h.params != f.cfg.Argon2id {
		t.Fatal("weak PHP hash was not upgraded")
	}
	login("lukk test")
	if get() != upgraded {
		t.Fatal("unchanged work factors caused rehash")
	}
	// Simulate a rolling change of driver. An existing Argon2id row must
	// never be rewritten as bcrypt, even if the configured work factor changes.
	f.cfg.PasswordDriver = "bcrypt"
	f.cfg.Argon2id = Argon2idOptions{}
	f.cfg.PasswordCost = 4
	f.dummy = []byte(legacy)
	login("lukk test")
	if get() != upgraded {
		t.Fatal("downgraded Argon2id to bcrypt")
	}
}

func TestArgon2idPHPImport(t *testing.T) {
	f := setup(t, func(c *Config) { importConfig(c); c.LoginTimebox = 0; argonConfig(c) })
	ctx := t.Context()
	source := phpSource(t)
	now := f.nowAt.Unix()
	u := PHPUser{Subject: "42", Name: "User", Email: "user@example.com", PasswordHash: legacyArgon, EncryptedTOTP: source.EncryptString(importedSeed), Confirmed: &now, RecoveryHashes: []string{legacyArgon}}
	if err := f.ImportPHP(ctx, PHPSnapshot{Guard: f.cfg.Guard, Users: []PHPUser{u}}, source); err != nil {
		t.Fatal(err)
	}
	result, err := f.Attempt(ctx, "client", u.Email, "lukk test")
	if err != nil || result.ChallengeToken == "" || result.Pair != nil {
		t.Fatal("import lost second factor", err)
	}
	for _, want := range []bool{true, false} {
		if used, err := f.UseRecoveryCode(ctx, u.Subject, "lukk test"); err != nil || used != want {
			t.Fatal("imported recovery code not single-use", err)
		}
	}
}

func TestArgon2idCustomRegistration(t *testing.T) {
	f := setup(t, func(c *Config) {
		argonConfig(c)
		c.Hooks.RegistrationRules = func(_ context.Context, input RegistrationInput) (object, error) { return input.Fields, nil }
	})
	in := Registration{Name: "User", Email: "custom@example.com"}
	for _, password := range []string{"", strings.Repeat("x", 256)} {
		in.Password = password
		_, err := f.Register(t.Context(), "caller", in)
		requireRefusal(t, err, 422, "password")
	}
	in.Password = strings.Repeat("x", 255)
	if _, err := f.Register(t.Context(), "caller", in); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Attempt(t.Context(), "caller", in.Email, in.Password); err != nil {
		t.Fatal(err)
	}
}
