//go:build integration

package lukk

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/stsepelin/lukk-go/database/migrations"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/mysql"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
)

func TestDirectoryAccounts(t *testing.T) {
	checkDirectoryAccounts(t, "sqlite::memory:")
}

// The same lifecycle runs with SQLite security state and a directory on
// SQLite, PostgreSQL or MySQL. The server databases already have host_members.
func checkDirectoryAccounts(t *testing.T, directoryURL string) {
	t.Helper()
	users := memberUsers()
	users.Connection = "directory"
	c := testConfig()
	c.Users = users
	c.ResetConnection = "directory"
	c.ResetTokens = DatabaseResetTokens{Table: "directory_resets"}
	c.EmailVerification, c.PasswordReset = true, true
	c.AuthURL, c.URLKey, c.ResetURL = "https://example.test/auth", secret(), "https://example.test/reset"
	var link string
	c.Notify = func(_ context.Context, _, _, value string) error { link = value; return nil }
	refuse := errors.New("incomplete anonymization")
	c.Hooks.DeleteUserUsing = func(ctx context.Context, p Principal) error {
		if !db.InTransaction(ctx) {
			t.Fatal("unprotected directory write")
		}
		if n, err := db.Table("host_members").Where("id", "=", p.Subject).Delete(ctx); err != nil || n != 1 {
			t.Fatalf("delete user: %d %v", n, err)
		}
		return refuse
	}
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	cfg.Database.Connections = map[string]config.Connection{"directory": {URL: directoryURL}}
	var updates, deletions int
	client := laraveltest.New(t, laravel.Options{
		Config: cfg, Drivers: []db.Driver{sqlite.Driver, postgres.Driver, mysql.Driver},
		Packages: []laravel.Package{Package{Default: c}},
		Listeners: []laravel.Listener{
			laravel.Listen(func(ctx context.Context, e model.Updated[hostMember]) error {
				if _, changed := e.Changed("password"); changed {
					updates++
					if db.InTransaction(ctx) {
						t.Error("observer joined password transaction")
					}
					// A best-effort audit write cannot undo a successful password change.
					if _, err := db.Exec(ctx, "INSERT INTO unavailable_audit_log(id) VALUES(1)"); err == nil {
						t.Error("expected audit failure")
					}
				}
				return nil
			}),
			laravel.Listen(func(ctx context.Context, e Event) error {
				if e.Kind == AccountDeleted {
					deletions++
				}
				return nil
			}),
		},
	})
	ctx := client.Context()
	if err := MigrateDatabase(ctx, db.From(ctx)); err != nil {
		t.Fatal(err)
	}
	remote := db.Connection(ctx, "directory")
	if err := migrations.CreateResetTokens(remote, "directory_resets"); err != nil {
		t.Fatal(err)
	}
	if db.From(remote).Dialect() == db.SQLite {
		createHostTables(t, remote)
	}
	s := From(ctx)
	const email = "directory@example.test"
	input := Registration{Name: "Remote", Email: email, Password: "password", PasswordConfirmation: "password"}
	result, err := s.Register(ctx, "client", input)
	if err != nil || result.Pair == nil {
		t.Fatal("directory registration", err)
	}
	_, err = s.Register(ctx, "client", input)
	requireRefusal(t, err, 422, "email")
	current := func() (hostMember, error) { return model.Query[hostMember]().Where("email", "=", email).First(remote) }
	row, err := current()
	if err != nil {
		t.Fatal(err)
	}
	subject := row.AuthIdentifier()
	if id, err := users.Link(ctx, subject); err != nil || id != 1 {
		t.Fatal("directory link", id, err)
	}
	verification, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.VerifyEmail(ctx, "client", verification); err != nil {
		t.Fatal(err)
	}
	if row, err = current(); err != nil || !row.HasVerifiedEmail() {
		t.Fatal("unverified directory row", err)
	}
	if err = s.ChangePassword(ctx, "client", result.Pair.AccessToken, PasswordChange{"password", "new-secret", "new-secret"}); err != nil {
		t.Fatal(err)
	}
	if row, err = current(); err != nil || updates != 1 || !s.hasher().CheckLogin("new-secret", row.Password) || s.hasher().CheckLogin("password", row.Password) {
		t.Fatal("password observer", updates, err)
	}
	if err = s.SendResetLink(ctx, "client", email); err != nil {
		t.Fatal(err)
	}
	reset, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.ResetPassword(ctx, "client", PasswordReset{email, reset.Query().Get("token"), "after-reset", "after-reset"}); err != nil {
		t.Fatal(err)
	}
	login, err := s.Attempt(ctx, "client", email, "after-reset")
	if err != nil || login.Pair == nil || updates != 2 {
		t.Fatal("directory login", updates, err)
	}
	if err = s.SendResetLink(ctx, "client", email); err != nil {
		t.Fatal(err)
	}
	if err = s.DeleteAccount(ctx, subject); !errors.Is(err, refuse) {
		t.Fatal("partial disposal", err)
	}
	if _, err = current(); err != nil || deletions != 0 {
		t.Fatal("directory deletion escaped rollback", deletions, err)
	}
	export, err := s.ExportAccount(ctx, subject)
	if err != nil || export["password_reset"] == nil || len(export["sessions"].([]object)) == 0 {
		t.Fatal("lost local history", err)
	}
	if p, err := s.ClaimSession(ctx, login.Pair.AccessToken); p != nil || err != nil {
		t.Fatal("failed erasure restored bearer", err)
	}
	s.cfg.Hooks.DeleteUserUsing = nil
	if err = s.DeleteAccount(ctx, subject); err != nil {
		t.Fatal(err)
	}
	if n, err := db.Table("directory_resets").Count(remote); err != nil || n != 0 {
		t.Fatal("directory reset link survived", n, err)
	}
	if _, err = current(); !db.IsNotFound(err) || deletions != 1 {
		t.Fatal("directory user survived", deletions, err)
	}
	if _, err = users.ResolveSubject(ctx, subject); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("local link survived", err)
	}
}

func TestDirectoryFailures(t *testing.T) {
	t.Parallel()
	var fail string
	d := failureDatabase(t, func(query string, _ []driver.NamedValue) error {
		if fail == query {
			return errInjectedIO
		}
		return nil
	})
	createHostTables(t, d.Context(t.Context()))
	users := memberUsers()
	users.Database = d
	f := setup(t, func(c *Config) { c.Users = users })
	f.register(t)
	for _, stage := range []string{"BEGIN", "COMMIT"} {
		fail = stage
		if err := f.Prune(t.Context(), 30); err != nil {
			t.Fatal("local pruning contacted the directory", err)
		}
		if _, err := f.ExportAccount(t.Context(), "1"); !errors.Is(err, errInjectedIO) {
			t.Fatal(stage, err)
		}
	}
	fail = ""
	if err := f.DeleteAccount(t.Context(), "1"); err != nil {
		t.Fatal(err)
	}
}

func TestDirectoryRollbackOnLocalFailure(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	directory := setup(t, nil).db
	remote := directory.Context(ctx)
	createHostTables(t, remote)
	users := memberUsers()
	users.Database = directory
	var fail string
	local := failureDatabase(t, func(query string, _ []driver.NamedValue) error {
		if fail != "" && strings.HasPrefix(strings.ToLower(query), fail) && strings.Contains(query, "lukk_users") {
			return errInjectedIO
		}
		return nil
	})
	c := testConfig()
	c.Users = users
	s, err := NewWithDatabase(local, c)
	if err != nil {
		t.Fatal(err)
	}
	input := Registration{Name: "User", Email: "test@example.com", Password: "password", PasswordConfirmation: "password"}
	if err := db.Transaction(local.Context(ctx), func(tx context.Context) error {
		_, err := s.Register(tx, "client", input)
		return err
	}); err == nil || !strings.Contains(err.Error(), "outside a caller transaction") {
		t.Fatal("unsafe cross-connection savepoint", err)
	}
	member := func() (hostMember, error) {
		return model.Query[hostMember]().Where("email", "=", input.Email).First(remote)
	}
	fail = "insert"
	if _, err = s.Register(ctx, "client", input); !errors.Is(err, errInjectedIO) {
		t.Fatal("expected failure creating the local link", err)
	}
	if _, err = member(); !db.IsNotFound(err) {
		t.Fatal("orphan directory user", err)
	}
	fail = ""
	if _, err = s.Register(ctx, "client", input); err != nil {
		t.Fatal(err)
	}
	u, err := member()
	if err != nil {
		t.Fatal(err)
	}
	fail = "delete"
	if err = s.DeleteAccount(ctx, u.AuthIdentifier()); !errors.Is(err, errInjectedIO) {
		t.Fatal("expected failure deleting the local link", err)
	}
	if saved, err := member(); err != nil || saved.AuthIdentifier() != u.AuthIdentifier() {
		t.Fatal("directory deletion escaped local rollback", err)
	}
	fail = ""
	if err = s.DeleteAccount(ctx, u.AuthIdentifier()); err != nil {
		t.Fatal("retry erasure", err)
	}
}

func TestDirectoryConfiguration(t *testing.T) {
	f := setup(t, nil)
	c := testConfig()
	users := memberUsers()
	users.Connection = "missing"
	c.Users = users
	if _, err := NewWithDatabase(f.db, c); err == nil {
		t.Fatal("standalone named directory")
	}
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	app, err := laravel.New(laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: c}}})
	if app != nil {
		defer app.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "unknown host connection") {
		t.Fatal("unconfigured directory", err)
	}
	cfg.Database.Connections = map[string]config.Connection{"missing": {URL: "sqlite::memory:"}}
	other := Config{Guard: "staff", Path: "staff/auth", Audience: "staff", Users: memberUsers()}
	app, err = laravel.New(laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: c, Guards: []Config{other}}}})
	if app != nil {
		defer app.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "host namespace") {
		t.Fatal("shared namespace for separate directories", err)
	}
	users.Database = f.db
	c.Users = users
	if _, err = configure(c); err == nil {
		t.Fatal("ambiguous directory")
	}
	users.Connection = ""
	c.Users = users
	createHostTables(t, f.db.Context(t.Context()))
	s, err := NewWithDatabase(f.db, c)
	if err != nil {
		t.Fatal(err)
	}
	serveFixture(t, s).register(t)
}

func TestHostProviderScope(t *testing.T) {
	for _, scope := range []string{"members", "staff", ""} {
		c := testConfig()
		base, other := memberUsers(), memberUsers()
		base.ProviderScope, other.ProviderScope = "members", scope
		c.Users = base
		staff := Config{Guard: "staff", Path: "staff/auth", Audience: "staff", Users: other}
		cfg := laraveltest.Config()
		cfg.Database.URL = "sqlite::memory:"
		app, err := laravel.New(laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: c, Guards: []Config{staff}}}})
		if app != nil {
			app.Close()
		}
		if scope == base.ProviderScope {
			if err != nil {
				t.Fatal(err)
			}
		} else if err == nil || !strings.Contains(err.Error(), "host namespace") {
			t.Fatal("shared namespace for different provider scopes", err)
		}
	}
}
