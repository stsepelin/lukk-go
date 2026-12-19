//go:build integration

package lukk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stsepelin/lukk-go/database/migrations"
	laravel "go.laravel.com"
	"go.laravel.com/console"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
)

func TestReleaseCommand(t *testing.T) {
	for _, tc := range []struct {
		name     string
		attempts int
		elapsed  time.Duration
		want     string
	}{
		{"missing", 0, 0, "No login lock found for [user@example.com] on guard [api]."},
		{"below threshold", 1, 0, "No login lock was held for [user@example.com]; cleared its failure count."},
		{"locked", 2, 0, "Released the login lock on [user@example.com]."},
		{"expired", 2, 31 * time.Second, "No login lock was held for [user@example.com]; cleared its failure count."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var released int
			f := setup(t, func(c *Config) {
				c.LockoutAttempts, c.ReleaseAfter = 2, 30
				c.NoLoginTimebox = true
				c.Hooks.OnEvent = func(_ context.Context, e Event) {
					if e.Kind == AccountReleased {
						released++
					}
				}
			})
			f.register(t)
			wrong := creds()
			wrong["password"] = "no"
			for range tc.attempts {
				f.call(t, 422, "POST", "/auth/login", wrong, "", "")
			}
			f.nowAt = f.nowAt.Add(tc.elapsed)
			var out bytes.Buffer
			c := console.New(nil, &out, io.Discard)
			args := []string{"lukk:release", " user@example.com ", "--purpose= login ", "--guard= api "}
			err := RunCommand(t.Context(), f.Server, args, c)
			if tc.attempts == 0 {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatal("missing lock was not reported", err)
				}
			} else if err != nil || !strings.Contains(out.String(), tc.want) {
				t.Fatal("unexpected release result", err, out.String())
			}
			if (released > 0) != (tc.name == "locked") {
				t.Fatal("incorrect release events", released)
			}
			if err := RunCommand(t.Context(), f.Server, args, c); err == nil || !strings.Contains(err.Error(), "No login lock found") {
				t.Fatal("repeat release succeeded", err)
			}
			f.call(t, 200, "POST", "/auth/login", creds(), "", "")
		})
	}
}

func TestPruneCommand(t *testing.T) {
	f := setup(t, func(c *Config) {
		c.LockoutAttempts = 1
		c.ReleaseAfter = 30
		c.NoLoginTimebox = true
		c.RefreshTTL = 60
	})
	ctx := t.Context()
	_, refresh := f.register(t)
	if _, err := f.RotateRefreshToken(ctx, refresh); err != nil {
		t.Fatal(err)
	}
	cfg := f.cfg
	cfg.Guard, cfg.Audience, cfg.ReleaseAfter = "staff", "staff", 0
	staff, err := NewWithDatabase(f.db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	other := serveFixture(t, staff)
	other.nowAt = f.nowAt
	wrong := creds()
	wrong["password"] = "no"
	for _, server := range []*fixture{f, other} {
		server.call(t, 422, "POST", "/auth/login", wrong, "", "")
	}
	prune := func(tokens, locks int) {
		t.Helper()
		var out bytes.Buffer
		if err := RunCommand(ctx, f.Server, []string{"lukk:prune", "--lockout-days=0"}, console.New(nil, &out, io.Discard)); err != nil {
			t.Fatal(err)
		}
		want := fmt.Sprintf("Pruned %d refresh token(s).\nPruned %d lockout counter(s).\nPruned 0 orphaned passkey(s).\n", tokens, locks)
		if out.String() != want {
			t.Fatal("prune output", out.String())
		}
	}
	f.nowAt = f.nowAt.Add(30 * time.Second)
	prune(0, 0)
	f.nowAt = f.nowAt.Add(time.Nanosecond)
	prune(0, 2)
	f.nowAt = f.nowAt.Add(31 * time.Second)
	prune(2, 0)
	f.nowAt = f.nowAt.Add(365 * 24 * time.Hour)
	prune(0, 0)
	other.nowAt = f.nowAt
	other.call(t, 423, "POST", "/auth/login", creds(), "", "")
	f.call(t, 200, "POST", "/auth/login", creds(), "", "")
}

func TestPruneBeforeMigrations(t *testing.T) {
	d, err := Connect("sqlite::memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	s, err := NewWithDatabase(d, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := RunCommand(t.Context(), s, []string{"lukk:prune"}, console.New(nil, &out, io.Discard)); err != nil || strings.Count(out.String(), "Pruned 0") != 3 {
		t.Fatal("unpublished tables", err, out.String())
	}
}

// TestPHPCommands compares exit status and operator-visible messages. Keys
// never enter the saved trace or a test diagnostic.
func TestPHPCommands(t *testing.T) {
	data, err := os.ReadFile("testdata/php-commands.json")
	if err != nil {
		t.Fatal(err)
	}
	var want map[string][]any
	if err := json.Unmarshal(data, &want); err != nil || len(want) != 10 {
		t.Fatal("invalid command fixture", err)
	}
	f := setup(t, func(c *Config) {
		c.NoLoginTimebox = true
		c.RefreshTTL, c.ReleaseAfter, c.LockoutAttempts = 60, 30, 2
		c.RateMultiplier = 10
	})
	f.register(t)
	run := func(name string, args ...string) {
		t.Helper()
		var out bytes.Buffer
		err := RunCommand(t.Context(), f.Server, args, console.New(nil, &out, io.Discard))
		text, code := strings.TrimSpace(out.String()), 0
		if err != nil {
			text, code = err.Error(), 1
		} else if name == "secret" {
			if !regexp.MustCompile("^[0-9a-f]{64}$").MatchString(text) {
				t.Fatal("invalid secret output")
			}
			text = "hex-256"
		} else if name == "keys" {
			lines := regexp.MustCompile("(?m)^LUKK_[A-Z_]+=.*$").FindAllString(text, -1)
			text = strings.Join(lines, "\n")
		}
		row := want[name]
		if len(row) != 2 || row[0] != float64(code) || row[1] != text {
			t.Errorf("%s differs from PHP command output or exit status", name)
		}
		delete(want, name)
	}
	wrong := creds()
	wrong["password"] = "wrong"
	fail := func() { f.call(t, 422, "POST", "/auth/login", wrong, "", "") }
	release := []string{"lukk:release", " USER@example.com ", "--purpose= login "}
	run("missing", release...)
	run("invalid", "lukk:release", "42", "--purpose=sessions")
	fail()
	run("partial", release...)
	fail()
	fail()
	run("held", release...)
	fail()
	fail()
	f.nowAt = f.nowAt.Add(31 * time.Second)
	run("expired", release...)
	run("active", "lukk:prune")
	f.nowAt = f.nowAt.Add(61 * time.Second)
	run("pruned", "lukk:prune")
	run("secret", "lukk:secret", "--show")
	run("keys", "lukk:keygen", "--algorithm=es256", "--kid=next")
	run("unsupported", "lukk:keygen", "--algorithm=hs256")
	if len(want) != 0 {
		t.Fatal("unexercised command fixtures")
	}
}

func TestPruneAfterLockoutUpgrade(t *testing.T) {
	d, err := Connect("sqlite::memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := d.Context(t.Context())
	// Upgrade an installation that already contains opaque identifier digests.
	if _, err := (db.Migrator{DB: d, Migrations: migrations.All()[:7]}).Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig()
	cfg.ReleaseAfter, cfg.LockoutAttempts = 30, 1
	s, err := NewWithDatabase(d, cfg)
	if err != nil {
		t.Fatal(err)
	}
	f := serveFixture(t, s)
	subject := "unregistered@example.com"
	key := (&request{Server: s}).identifierSubject(subject)
	then := f.now().Unix() - 3600
	if _, err := db.Exec(ctx, "INSERT INTO lukk_identifier_locks(subject,attempts,last_failed,locked) VALUES(?,1,?,?)", key.IdentifierDigest, then, then); err != nil {
		t.Fatal(err)
	}
	if err := MigrateDatabase(ctx, d); err != nil {
		t.Fatal(err)
	}
	if report, err := s.PruneWithReport(ctx, 1); err != nil || report.Lockouts != 0 {
		t.Fatal("pruned a lock with unknown guard", report, err)
	}
	if row, err := s.cfg.Lockouts.Find(ctx, key); err != nil || row.Locked == nil || *row.Locked != then {
		t.Fatal("lost prior lock", err)
	}
	f.call(t, 422, "POST", "/auth/login", object{"email": subject, "password": "wrong"}, "", "")
	f.nowAt = f.nowAt.Add(31 * time.Second)
	if report, err := s.PruneWithReport(ctx, 1); err != nil || report.Lockouts != 1 {
		t.Fatal("did not prune newly attributed lock", report, err)
	}
}

type failingPrune struct {
	DatabaseLockouts
	err error
}

func (r failingPrune) Prune(ctx context.Context, before int64) error {
	if !db.InTransaction(ctx) {
		return errors.New("expected a transaction")
	}
	if err := r.DatabaseLockouts.Prune(ctx, before); err != nil {
		return err
	}
	return r.err
}

func TestPruneReportAfterCommit(t *testing.T) {
	failure := errors.New("maintenance unavailable")
	f := setup(t, func(c *Config) {
		c.RefreshTTL = 60
		c.Lockouts = failingPrune{err: failure}
	})
	f.register(t)
	f.nowAt = f.nowAt.Add(61 * time.Second)
	if report, err := f.PruneWithReport(t.Context(), 30); !errors.Is(err, failure) || report != (PruneReport{}) {
		t.Fatal("reported uncommitted changes or bypassed custom storage", report, err)
	}
	f.cfg.Lockouts = failingPrune{}
	if report, err := f.PruneWithReport(t.Context(), 30); err != nil || report != (PruneReport{RefreshTokens: 1, Lockouts: -1}) {
		t.Fatal("wrong committed report after retry", report, err)
	}
}

func TestSessionHistoryUpgrade(t *testing.T) {
	t.Parallel()
	d, err := Connect("sqlite::memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := d.Context(t.Context())
	if _, err := (db.Migrator{DB: d, Migrations: migrations.All()[:9]}).Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	s, err := NewWithDatabase(d, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	f := serveFixture(t, s)
	now := f.nowAt.Unix()
	fid, token := secret(), secret()
	if _, err := db.Exec(ctx, "INSERT INTO lukk_users(id,email,password,handle) VALUES(1,?,?,?)", "legacy@example.test", []byte("unused"), secret()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "INSERT INTO lukk_families(id,user_id,guard_name,created,expires,amr) VALUES(?,1,?,?,?,?)", fid, s.cfg.Guard, now-30, now+3600, "pwd"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "INSERT INTO lukk_tokens(digest,family) VALUES(?,?)", s.refreshDigest(token), fid); err != nil {
		t.Fatal(err)
	}
	if err := MigrateDatabase(ctx, d); err != nil {
		t.Fatal(err)
	}
	if local, err := s.localOrigin(ctx, fid); err != nil || !local {
		t.Fatal("legacy family not backfilled", err)
	}
	if _, err := s.RotateRefreshToken(ctx, token); err != nil {
		t.Fatal(err)
	}
	data, err := s.ExportAccount(ctx, "1")
	if err != nil {
		t.Fatal(err)
	}
	rows := data["sessions"].([]object)
	if len(rows) != 2 || rows[0]["created_at"] != nil || rows[0]["last_rotated_at"] != iso(&now) || rows[1]["created_at"] != iso(&now) || rows[1]["last_rotated_at"] != nil || rows[1]["authenticated_at"] != iso(new(now-30)) {
		t.Fatal("incorrect history for a session created before the upgrade")
	}
}

func TestPruneCommandCustomStore(t *testing.T) {
	t.Parallel()
	failure := errors.New("cannot prune")
	f := setup(t, func(c *Config) { c.Lockouts = failingPrune{err: failure} })
	var out bytes.Buffer
	command := func() error {
		return RunCommand(t.Context(), f.Server, []string{"lukk:prune"}, console.New(nil, &out, io.Discard))
	}
	if err := command(); !errors.Is(err, failure) || out.Len() != 0 {
		t.Fatal("prune reported success during failure", err)
	}
	f.cfg.Lockouts = failingPrune{}
	if err := command(); err != nil || !strings.Contains(out.String(), "Pruned lockout counter(s) (count unavailable).") {
		t.Fatal("custom count was not identified", err)
	}
}

func TestReleaseOnUnavailableAccountStore(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	if _, err := f.db.ExecContext(t.Context(), "DROP TABLE lukk_users"); err != nil {
		t.Fatal(err)
	}
	if err := f.Release(t.Context(), "user@example.test", "login"); err == nil {
		t.Fatal("failed lookup reported as successful release")
	}
}

func TestInstalledCommandConfiguration(t *testing.T) {
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	cfg.App.BasePath = t.TempDir()
	path := filepath.Join(cfg.App.BasePath, ".env")
	if err := os.WriteFile(path, []byte("APP_NAME=Lukk\n"), 0600); err != nil {
		t.Fatal(err)
	}
	app := laraveltest.New(t, laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: testConfig()}}})
	app.Command("lukk:secret --guard=staff").AssertSuccessful()
	if content, err := os.ReadFile(path); err != nil || !strings.Contains(string(content), "LUKK_STAFF_SECRET=") {
		t.Fatal("secret not written to configured base path", err)
	}
	app.Command("lukk:release example --guard=missing").AssertFailed()
	// A missing registered server must stop the sweep before any guard runs.
	guards := laravel.ServicesOf[*Guards](app.Context())
	guards.names = append(guards.names, "missing")
	app.Command("lukk:prune").AssertFailed()
}

func TestReleaseCommandIdentifiers(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, field, identifier string }{
		{"email case preserved", "email", "Ada@Example.test"},
		{"custom username", "employee_id", "Staff-42"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t, func(c *Config) {
				c.Identifier = tc.field
				c.LockoutAttempts = 1
				c.NoLoginTimebox = true
			})
			in := creds()
			delete(in, "email")
			in[tc.field] = tc.identifier
			f.call(t, 200, "POST", "/auth/register", in, "", "")
			wrong := object{tc.field: tc.identifier, "password": "wrong"}
			f.call(t, 422, "POST", "/auth/login", wrong, "", "")
			f.call(t, 423, "POST", "/auth/login", in, "", "")
			var out bytes.Buffer
			console := console.New(nil, &out, io.Discard)
			if err := RunCommand(t.Context(), f.Server, []string{"lukk:release", "  " + tc.identifier + "  "}, console); err != nil || !strings.Contains(out.String(), "Released the login lock on ["+tc.identifier+"].") {
				t.Fatal("missing account release", err)
			}
			f.call(t, 200, "POST", "/auth/login", in, "", "")
			if err := RunCommand(t.Context(), f.Server, []string{"lukk:release", "42", "--purpose=confirm"}, console); err == nil || err.Error() != "No confirm lock found for [42] on guard [api]." {
				t.Fatal("missing numeric subject refusal", err)
			}
		})
	}
}

func TestPruneCommandRetainsUnexpiredFamilies(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { c.RefreshTTL = 60 })
	ctx := t.Context()
	f.register(t)
	f.nowAt = f.nowAt.Add(30 * time.Second)
	active, err := f.StartSession(ctx, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := f.StartSession(ctx, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	activeID, revokedID := f.verify(active.AccessToken).Family, f.verify(revoked.AccessToken).Family
	if err = f.RevokeSession(ctx, revokedID); err != nil {
		t.Fatal(err)
	}
	f.nowAt = f.nowAt.Add(31 * time.Second)
	var out bytes.Buffer
	if err = RunCommand(ctx, f.Server, []string{"lukk:prune"}, console.New(nil, &out, io.Discard)); err != nil || !strings.Contains(out.String(), "Pruned 1 refresh token(s).") {
		t.Fatal("unexpected prune result", err)
	}
	rows, err := f.SessionsForSubject(ctx, "1")
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, row := range rows {
		found[row.ID] = row.Revoked != nil
	}
	if !maps.Equal(found, map[string]bool{activeID: false, revokedID: true}) {
		t.Fatal("wrong session retention")
	}
}

func TestPruneCommandSchedule(t *testing.T) {
	for _, tc := range []struct {
		name     string
		disabled bool
	}{
		{"default", false}, {"disabled", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := laraveltest.Config()
			cfg.Database.URL = "sqlite::memory:"
			app := laraveltest.New(t, laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: testConfig(), DisableScheduling: tc.disabled}}})
			res := app.Command("schedule:list --json").AssertSuccessful()
			var tasks []struct{ Command, Expression string }
			if err := json.Unmarshal([]byte(res.Stdout), &tasks); err != nil {
				t.Fatal(err)
			}
			count := 0
			for _, task := range tasks {
				if strings.Contains(task.Command, "lukk:prune") {
					count++
					if task.Expression != "0 0 * * *" {
						t.Fatal("expected daily pruning", task.Expression)
					}
				}
			}
			if tc.disabled && count != 0 || !tc.disabled && count != 1 {
				t.Fatal("unexpected prune schedule count", count)
			}
		})
	}
}
