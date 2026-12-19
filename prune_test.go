//go:build integration

package lukk

import (
	"context"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stsepelin/lukk-go/database/migrations"
	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/db"
	"go.laravel.com/model"
)

func TestPruneRollsBackSweep(t *testing.T) {
	t.Parallel()
	// A single expired token should survive a failure at any point in
	// the sweep, including errors raised after its family was deleted.
	var selected string
	offline := errors.New("maintenance offline")
	d := failureDatabase(t, func(query string, args []driver.NamedValue) error {
		if selected == "" {
			return nil
		}
		q := strings.ReplaceAll(strings.ToLower(query), "\"", "")
		if len(args) > 0 && (strings.Contains(q, "sqlite_master") || strings.Contains(q, "pragma_table_xinfo")) {
			if args[0].Value == selected {
				return offline
			}
		} else if strings.Contains(q, selected) {
			return offline
		}
		return nil
	})
	cfg := testConfig()
	cfg.ReleaseAfter, cfg.LockoutAttempts = 10, 2
	s, err := NewWithDatabase(d, cfg)
	if err != nil {
		t.Fatal(err)
	}
	f := serveFixture(t, s)
	f.register(t)
	f.nowAt = f.nowAt.Add(time.Duration(s.cfg.RefreshTTL+1) * time.Second)
	ctx := d.Context(t.Context())
	for _, tc := range []struct{ name, statement string }{
		{"temporary schema", "lukk_limits"},
		{"temporary rows", "delete from lukk_limits"},
		{"rotation history", "delete from lukk_tokens"},
		{"families", "delete from lukk_families"},
		{"issuance schema", "lukk_issuance"},
		{"issuance rows", "delete from lukk_issuance"},
		{"passkey cleanup", "delete from lukk_credentials"},
		{"lockout schema", "lukk_lockouts"},
		{"stale lockouts", "delete from lukk_lockouts where locked is null"},
		{"released lockouts", "delete from lukk_lockouts where locked <"},
		{"commit", "commit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selected = tc.statement
			report, err := f.PruneWithReport(ctx, 1)
			selected = ""
			if !errors.Is(err, offline) || report != (PruneReport{}) {
				t.Fatalf("expected failed sweep, got %+v and %v", report, err)
			}
			if n, err := db.Table("lukk_tokens").Count(ctx); err != nil || n != 1 {
				t.Fatal("failed sweep removed a token", n, err)
			}
		})
	}
	report, err := f.PruneWithReport(ctx, 1)
	if err != nil || report.RefreshTokens != 1 {
		t.Fatal("retry did not remove the expired token", report, err)
	}
}

func TestPruneIdentifierMetadata(t *testing.T) {
	t.Parallel()
	offline := errors.New("unavailable columns")
	d := failureDatabase(t, func(query string, args []driver.NamedValue) error {
		if strings.Contains(query, "pragma_table_xinfo") && len(args) > 0 && args[0].Value == "lukk_identifier_locks" {
			return offline
		}
		return nil
	})
	if _, err := pruneLocks(d.Context(t.Context()), 1, &lockExpiry{"api", 1}); !errors.Is(err, offline) {
		t.Fatal(err)
	}
	older, err := Connect("sqlite::memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer older.Close()
	ctx := older.Context(t.Context())
	if _, err := (db.Migrator{DB: older, Migrations: migrations.All()[:4]}).Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "INSERT INTO lukk_identifier_locks(subject,attempts,last_failed,locked) VALUES(?,1,1,1)", digest("old")); err != nil {
		t.Fatal(err)
	}
	if n, err := pruneLocks(ctx, 10, &lockExpiry{"api", 10}); err != nil || n != 0 {
		t.Fatal("removed an unscoped lock", n, err)
	}
	if n, err := pruneCredentials(context.WithValue(ctx, passkeyGuardKey{}, "admin"), memberUsers()); err != nil || n != 0 {
		t.Fatal("scoped legacy sweep", n, err)
	}
	if n, err := pruneCredentials(ctx, memberUsers()); err != nil || n != 0 {
		t.Fatal("queried host data before links existed", n, err)
	}
}

func TestPruneChangedFamily(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	f.register(t)
	f.nowAt = f.nowAt.Add(time.Duration(f.cfg.RefreshTTL+1) * time.Second)
	ctx := f.db.Context(t.Context())
	// Fail a repeated delete instead of waiting indefinitely for a missing progress check.
	if _, err := db.Exec(ctx, "CREATE TABLE prune_attempts (id TEXT PRIMARY KEY)"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "CREATE TRIGGER keep_family BEFORE DELETE ON lukk_families BEGIN INSERT INTO prune_attempts VALUES(OLD.id); SELECT RAISE(IGNORE); END"); err != nil {
		t.Fatal(err)
	}
	if report, err := f.PruneWithReport(ctx, 1); err == nil || !strings.Contains(err.Error(), "expired family changed") || report != (PruneReport{}) {
		t.Fatal(report, err)
	}
	if n, err := db.Table("lukk_tokens").Count(ctx); err != nil || n != 1 {
		t.Fatal("orphaned family after failed delete", n, err)
	}
}

type customPasskeySweep struct {
	DatabasePasskeys
	fail error
}

func (s customPasskeySweep) PruneOrphaned(context.Context) error { return s.fail }
func TestPruneCustomPasskeyCounters(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { c.Passkeys = customPasskeySweep{} })
	report, err := f.PruneWithReport(t.Context(), 1)
	if err != nil || report.Passkeys != -1 {
		t.Fatal(report, err)
	}
	total := PruneReport{Passkeys: 3}
	total.add(report)
	total.add(PruneReport{Passkeys: 4})
	if total.Passkeys != -1 {
		t.Fatal("unknown custom count lost", total)
	}
	offline := errors.New("passkey store down")
	f.cfg.Passkeys = customPasskeySweep{fail: offline}
	if err = f.Prune(t.Context(), 1); !errors.Is(err, offline) {
		t.Fatal(err)
	}
}

type mismatchedHostSubjects struct{ HostUsers[hostMember] }

func (mismatchedHostSubjects) existingHostSubjects(context.Context, []string) ([]string, error) {
	return []string{"someone-else"}, nil
}

func TestPruneRefusesAmbiguousOwnership(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	ctx := f.db.Context(t.Context())
	user := models.User{Handle: secret(), ProviderKey: new("MEMBERS:1"), Password: []byte{}}
	if err := model.Create(ctx, &user); err != nil {
		t.Fatal(err)
	}
	if ok, err := f.cfg.Passkeys.Store(ctx, models.Passkey{ID: "orphan", UserID: user.ID, Created: new(int64(1)), Credential: []byte("sealed")}); err != nil || !ok {
		t.Fatal(err)
	}
	members := memberUsers()
	f.cfg.Users = members
	// SQLite's LIKE is case insensitive, but namespaces are exact.
	if report, err := f.PruneWithReport(ctx, 1); err != nil || report.Passkeys != 0 {
		t.Fatal("wrong namespace", report, err)
	}
	if _, err := db.Exec(ctx, "UPDATE lukk_users SET provider_key='members:bad/id' WHERE id=?", user.ID); err != nil {
		t.Fatal(err)
	}
	if report, err := f.PruneWithReport(ctx, 1); err != nil || report.Passkeys != 0 {
		t.Fatal("invalid host link", report, err)
	}
	if _, err := db.Exec(ctx, "UPDATE lukk_users SET provider_key='members:1' WHERE id=?", user.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.Prune(ctx, 1); err == nil {
		t.Fatal("ignored missing native table")
	}
	f.cfg.Users = mismatchedHostSubjects{members}
	if err := f.Prune(ctx, 1); err == nil || !strings.Contains(err.Error(), "host primary key") {
		t.Fatal("accepted a different account", err)
	}
	f.cfg.Users = members
	createHostTables(t, ctx)
	if _, err := db.Exec(ctx, "INSERT INTO host_members (id,name,email,password) VALUES (1,'Member','member@example.com','unused')"); err != nil {
		t.Fatal(err)
	}
	if report, err := f.PruneWithReport(ctx, 1); err != nil || report.Passkeys != 0 {
		t.Fatal("removed a live member credential", report, err)
	}
	if _, err := f.cfg.Passkeys.FindByCredentialID(ctx, "orphan"); err != nil {
		t.Fatal("live credential lost", err)
	}
	if _, err := db.Exec(ctx, "DELETE FROM host_members WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "CREATE TRIGGER retain_key BEFORE DELETE ON lukk_credentials BEGIN SELECT RAISE(ABORT, 'frozen'); END"); err != nil {
		t.Fatal(err)
	}
	if err := f.Prune(ctx, 1); err == nil || !strings.Contains(err.Error(), "frozen") {
		t.Fatal("did not propagate delete failure", err)
	}
	if _, err := f.cfg.Passkeys.FindByCredentialID(ctx, "orphan"); err != nil {
		t.Fatal("credential was removed", err)
	}
}
