//go:build integration

package lukk

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"go.laravel.com/db"
)

func TestEndSessionAction(t *testing.T) {
	f := setup(t, func(c *Config) { c.Limits = map[string]RateLimit{"refresh": {Attempts: 1, DecaySeconds: 10}} })
	ctx := t.Context()
	access, first := f.register(t)
	other, err := f.StartSession(ctx, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.EndSession(ctx, "", []string{"unknown", "unknown"}, "test"); err != nil {
		t.Fatal(err)
	}
	var limited *LogoutRateLimitError
	if err = f.EndSession(ctx, "", []string{first}, "test"); !errors.As(err, &limited) || limited.RetryAfter != 10*time.Second {
		t.Fatal("missing limit", err)
	}
	f.call(t, 200, "GET", "/user", nil, access, "")
	if err = f.EndSession(ctx, access, []string{first, other.RefreshToken}, "test"); err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{access, other.AccessToken} {
		f.call(t, 401, "GET", "/user", nil, a, "")
	}
	if err = f.EndSession(ctx, access, []string{first}, "test"); !errors.As(err, &limited) {
		t.Fatal("replayed bearer bypassed limiter", err)
	}
	if err = f.EndSession(ctx, "", nil, ""); err == nil {
		t.Fatal("missing caller")
	}
	if err = f.EndSession(ctx, "", []string{"x", "y", "z"}, "test"); err == nil {
		t.Fatal("excessive lookups")
	}
	f.nowAt = f.nowAt.Add(10 * time.Second)
	if err = f.EndSession(ctx, "", []string{first}, "test"); err != nil {
		t.Fatal(err)
	}
}

func TestDeleteAccountAction(t *testing.T) {
	ctx := t.Context()
	f := setup(t, func(c *Config) { c.Users = SubjectUsers{Generate: func() string { return "host-id" }} })
	access, raw := f.register(t)
	if err := f.DeleteAccount(ctx, "1"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("erased by private ID", err)
	}
	f.call(t, 200, "GET", "/user", nil, access, "")
	f.cfg.Hooks.DeleteUserUsing = func(ctx context.Context, p Principal) error {
		if !db.InTransaction(ctx) || p.AuthIdentifier() != "host-id" || p.FamilyID != "" {
			t.Error("wrong disposal context")
		}
		return errors.New("test refusal")
	}
	if err := f.DeleteAccount(ctx, "host-id"); err == nil {
		t.Fatal("erasure succeeded despite refusal")
	}
	if _, err := f.RotateRefreshToken(ctx, raw); !errors.Is(err, ErrInvalidRefreshToken) {
		t.Fatal("session survived failed erasure", err)
	}
	f.call(t, 200, "POST", "/auth/login", creds(), "", "")
	f.cfg.Hooks.DeleteUserUsing = nil
	if err := f.DeleteAccount(ctx, "host-id"); err != nil {
		t.Fatal(err)
	}
	if data, err := f.ExportAccount(ctx, "host-id"); !errors.Is(err, sql.ErrNoRows) || data != nil {
		t.Fatal("erased account still present", err)
	}
}

func TestSubjectAdministration(t *testing.T) {
	f := setup(t, func(c *Config) {
		c.Abilities = true
		c.Users = SubjectUsers{Generate: func() string { return "host-id" }}
	})
	ctx := t.Context()
	_, raw := f.register(t)
	if _, err := f.db.Exec(ctx, "UPDATE lukk_users SET username='another-name' WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	export, err := f.ExportAccount(ctx, "host-id")
	if err != nil || export["account"].(object)["identifier"] != "user@example.com" {
		t.Fatal("wrong guard identifier", err)
	}
	if err = f.SetAbilitiesForSubject(ctx, "1", nil); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("accepted private ID", err)
	}
	for range 2 {
		if err = f.SetAbilitiesForSubject(ctx, "host-id", []string{"orders.read"}); err != nil {
			t.Fatal(err)
		}
	}
	pair, err := f.RotateRefreshToken(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	p, err := f.ClaimSession(ctx, pair.AccessToken)
	if err != nil || p == nil || !p.Can("orders.read") {
		t.Fatal("missing grant", err)
	}
	other, err := f.StartSessionForSubject(ctx, "host-id", SessionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err = f.RevokeSessionsForSubject(ctx, "host-id", p.FamilyID); err != nil {
		t.Fatal(err)
	}
	f.call(t, 200, "GET", "/user", nil, pair.AccessToken, "")
	f.call(t, 401, "GET", "/user", nil, other.AccessToken, "")
}
