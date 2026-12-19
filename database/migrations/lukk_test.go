//go:build integration

package migrations

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"

	"go.laravel.com/db"
	"go.laravel.com/db/mysql"
	"go.laravel.com/db/sqlite"
	sqliteDriver "modernc.org/sqlite"
)

func TestReplayMigrations(t *testing.T) {
	t.Parallel()
	d, err := db.Open(db.Config{URL: "sqlite::memory:"}, sqlite.Driver)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := d.Context(t.Context())
	if _, err := d.Exec(ctx, "CREATE TABLE no_owner_key (user_id INTEGER)"); err != nil {
		t.Fatal(err)
	}
	if err := detachOwner(ctx, "no_owner_key"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("missing ownership constraint", err)
	}
	// Re-run the actual migration callbacks, bypassing the migrator's
	// completed list to simulate recovery from an interrupted upgrade.
	for range 2 {
		for _, m := range All() {
			if err := m.Run(ctx); err != nil {
				t.Fatalf("%s: %v", m.Name, err)
			}
		}
	}
	for _, tc := range []struct{ name, column string }{
		{"lukk_families", "guard_name"}, {"lukk_tokens", "created"}, {"lukk_users", "provider_key"},
		{"lukk_credentials", "guard_name"}, {"lukk_credentials", "transports"}, {"lukk_issuance", "lifetime"}, {"lukk_challenges", "external_binding"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if exists, err := d.Schema().HasColumn(ctx, tc.name, tc.column); err != nil || !exists {
				t.Fatal("missing", tc.column, err)
			}
		})
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	for _, m := range All() {
		if err := m.Run(cancelled); !errors.Is(err, context.Canceled) {
			t.Errorf("%s ignored cancelled schema read: %v", m.Name, err)
		}
	}
}

func TestReadOnlyMigrations(t *testing.T) {
	t.Parallel()
	d, err := db.Open(db.Config{URL: "sqlite::memory:"}, sqlite.Driver)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := d.Context(t.Context())
	if _, err := db.Exec(ctx, "PRAGMA query_only=ON"); err != nil {
		t.Fatal(err)
	}
	if err := create(ctx); err == nil {
		t.Fatal("initial schema ignored DDL failure")
	}
	if _, err := db.Exec(ctx, "PRAGMA query_only=OFF"); err != nil {
		t.Fatal(err)
	}
	if err := create(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "PRAGMA query_only=ON"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		run  func(context.Context) error
	}{
		{"scope passkeys", scopePasskeys}, {"scope standalone owner", scopeStandaloneErasure}, {"add passkey metadata", passkeyMetadata}, {"link host accounts", hostAccounts}, {"session issuance", sessionIssuance},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.run(ctx); err == nil {
				t.Fatal("ignored DDL failure")
			}
		})
	}
}

// Capture MySQL's generated DDL independently of server settings. Real
// MySQL execution and concurrency are covered by scripts/databases.sh.
type schemaRecorder struct {
	driver.Connector
	statements      []string
	foreignKeyQuery string
	fail            error
}

func (r *schemaRecorder) Connect(ctx context.Context) (driver.Conn, error) {
	c, err := r.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &recordingConn{c, r}, nil
}

type recordingConn struct {
	driver.Conn
	recorder *schemaRecorder
}

func (c *recordingConn) QueryContext(ctx context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	var response string
	switch {
	case strings.Contains(query, "information_schema.key_column_usage"):
		response = "SELECT 'lukk_families_user_id_foreign' AS name, 'user_id' AS `columns`, '' AS foreign_schema, 'lukk_users' AS foreign_table, 'id' AS foreign_columns, 'no action' AS on_update, 'cascade' AS on_delete"
		if c.recorder.foreignKeyQuery != "" {
			response = c.recorder.foreignKeyQuery
		}
	case strings.Contains(query, "information_schema.statistics"):
		response = "SELECT '' AS name,'' AS columns,0 AS `unique`,0 AS `primary` WHERE 0"
	case strings.Contains(query, "information_schema.tables"), strings.Contains(query, "information_schema.columns"):
		response = "SELECT 0"
	default:
		return nil, errors.New("unexpected schema query: " + query)
	}
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, response, nil)
}
func (c *recordingConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	c.recorder.statements = append(c.recorder.statements, strings.ToLower(query))
	return driver.RowsAffected(0), c.recorder.fail
}

type recordingDriver struct {
	db.Driver
	recorder *schemaRecorder
}

func (d recordingDriver) Open(db.Config) (*sql.DB, db.Dialect, error) {
	return sql.OpenDB(d.recorder), db.MySQL, nil
}

func TestMySQLIdentityCollations(t *testing.T) {
	t.Parallel()
	connector, err := sqliteDriver.NewConnector(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	r := &schemaRecorder{Connector: connector}
	d, err := db.Open(db.Config{URL: "mysql://fixture"}, recordingDriver{mysql.Driver, r})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := d.Context(t.Context())
	for _, m := range All() {
		if err := m.Run(ctx); err != nil {
			t.Fatalf("%s: %v", m.Name, err)
		}
	}
	// Inspect each column separately so an adjacent binary column doesn't
	// mask an accidental fallback to the database's default collation.
	ddl := strings.Join(r.statements, "\n")
	for _, column := range []string{"email", "username", "purpose", "provider_key", "subject", "guard_name", "handle", "family"} {
		t.Run(column, func(t *testing.T) {
			charset := "ascii"
			if column == "email" || column == "username" || column == "purpose" {
				charset = "utf8mb4"
			}
			found := false
			for _, line := range strings.Split(ddl, "\n") {
				// Purpose was introduced before the migration changing its collation.
				if column == "purpose" && !strings.HasPrefix(line, "alter table") {
					continue
				}
				_, tail, ok := strings.Cut(line, "`"+column+"` varchar(")
				if !ok {
					continue
				}
				definition, _, _ := strings.Cut(tail, ",")
				if !strings.Contains(definition, charset+"_bin") {
					t.Errorf("missing binary collation in %s", definition)
				}
				found = true
			}
			if !found {
				t.Fatalf("missing column %s in %s", column, ddl)
			}
		})
	}
	if !strings.Contains(ddl, "drop foreign key `lukk_families_user_id_foreign`") || !strings.Contains(ddl, "`aaguid` varchar(36)") || !strings.Contains(ddl, "`transports` text") {
		t.Fatalf("unexpected owner or passkey DDL: %s", ddl)
	}
	// Preserve unrelated relationships when the old user_id constraint is
	// absent, and avoid rebuilding an already detached owner.
	for _, tc := range []struct {
		column, action string
		alter          bool
	}{
		{"account_id", "cascade", true},
		{"user_id,account_id", "cascade", true},
		{"user_id", "set null", false},
	} {
		r.foreignKeyQuery = "SELECT 'existing' AS name, '" + tc.column + "' AS `columns`, '' AS foreign_schema, 'lukk_users' AS foreign_table, 'id' AS foreign_columns, 'no action' AS on_update, '" + tc.action + "' AS on_delete"
		r.statements = nil
		if err := detachOwner(ctx, "lukk_families"); err != nil {
			t.Fatal(err)
		}
		if (len(r.statements) > 0) != tc.alter || strings.Contains(strings.Join(r.statements, " "), "drop foreign key") {
			t.Fatal(tc, r.statements)
		}
	}
	r.foreignKeyQuery = ""
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := detachOwner(cancelled, "lukk_families"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := scopeErasure(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatalf("ignored owner inspection error: %v", err)
	}
	r.statements = nil
	r.fail = errors.New("alter denied")
	if err := scopeLockouts(ctx); !errors.Is(err, r.fail) {
		t.Fatalf("ignored failure to change purpose collation: %v", err)
	}
	if len(r.statements) != 1 {
		t.Fatal("continued after failed alteration", r.statements)
	}
}
