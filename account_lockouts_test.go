//go:build integration

package lukk

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"
)

func TestAccountCounterSchemas(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	checkAccountCounterSchemas(t, f.db)
}

// Run last on each disposable database. Keep the Go tables intact while
// exercising an unpublished store and the original PHP column names.
func checkAccountCounterSchemas(t *testing.T, d *db.DB) {
	t.Helper()
	c := testConfig()
	c.RateMultiplier = 100
	s, err := NewWithDatabase(d, c)
	if err != nil {
		t.Fatal(err)
	}
	ctx := d.Context(t.Context())
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	registerUser := func(email string) string {
		t.Helper()
		if _, err := s.Register(ctx, "legacy", Registration{Name: "Legacy", Email: email, Password: "password", PasswordConfirmation: "password"}); err != nil {
			t.Fatal(err)
		}
		var uid int64
		if err := s.row(ctx, "SELECT id FROM lukk_users WHERE email=?", email).Scan(&uid); err != nil {
			t.Fatal(err)
		}
		return strconv.FormatInt(uid, 10)
	}
	check := func(subject string, count int) []object {
		t.Helper()
		export, err := s.ExportAccount(ctx, subject)
		if err != nil {
			t.Fatal(err)
		}
		rows := export["lockouts"].([]object)
		raw, err := json.Marshal(rows)
		if err != nil || len(rows) != count || strings.Contains(string(raw), "idn:") || strings.Contains(string(raw), "@") || count == 0 && string(raw) != "[]" {
			t.Fatalf("unexpected lockouts %s: %v", raw, err)
		}
		if err := s.DeleteAccount(ctx, subject); err != nil {
			t.Fatal(err)
		}
		return rows
	}
	subject := registerUser("legacy@example.test")
	unpublished := registerUser("unpublished@example.test")
	single := registerUser("single@example.test")
	exec("ALTER TABLE lukk_identifier_locks RENAME TO original_identifiers")
	exec("INSERT INTO lukk_lockouts(user_id,purpose,attempts,first_failed,last_failed) VALUES(?, 'login', 2, 100, 100)", single)
	check(single, 1)
	exec("ALTER TABLE lukk_lockouts RENAME TO original_counters")
	defer exec("ALTER TABLE original_counters RENAME TO lukk_lockouts")
	check(unpublished, 0)
	exec("ALTER TABLE original_identifiers RENAME TO lukk_identifier_locks")
	exec("CREATE TABLE lukk_lockouts (purpose VARCHAR(32), subject VARCHAR(255), guard VARCHAR(64), attempts INTEGER, created_at TIMESTAMP NULL, updated_at TIMESTAMP NULL, locked_at TIMESTAMP NULL)")
	defer exec("DROP TABLE lukk_lockouts")
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	for i, key := range []string{"idn:legacy@example.test", "idn:sha256:" + emailHash("legacy@example.test"), "id:" + subject, subject, "idn:other@example.test"} {
		for _, guard := range []string{"api", "staff", "API"} {
			exec("INSERT INTO lukk_lockouts(subject,guard,purpose,attempts,created_at,updated_at) VALUES(?,?,?,?,?,?)", key, guard, "login", i+1, now, now)
		}
	}
	for _, row := range check(subject, 4) {
		if len(row) != 5 || row["purpose"] != "login" || row["attempts"].(int) > 4 || row["locked_at"] != nil || row["first_failed_at"] != iso(new(now.Unix())) || row["last_failed_at"] != row["first_failed_at"] {
			t.Fatalf("counter summary: %#v", row)
		}
	}
	var n int
	if err := s.row(ctx, "SELECT count(*) FROM lukk_lockouts WHERE guard IN ('staff','API') OR subject='idn:other@example.test'").Scan(&n); err != nil || n != 11 {
		t.Fatal("unrelated counters changed", n, err)
	}
	if err := s.row(ctx, "SELECT count(*) FROM lukk_lockouts").Scan(&n); err != nil || n != 11 {
		t.Fatal("legacy counters retained", n, err)
	}
}

func TestAccountCounterFailure(t *testing.T) {
	t.Parallel()
	f, fault := faultFixture(t, nil)
	f.register(t)
	ctx := f.db.Context(t.Context())
	if _, err := db.Exec(ctx, "DROP TABLE lukk_lockouts"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "CREATE TABLE lukk_lockouts(subject TEXT, guard TEXT)"); err != nil {
		t.Fatal(err)
	}
	if data, err := f.ExportAccount(ctx, "1"); err == nil || data != nil {
		t.Fatal("hid malformed counter schema")
	}
	fault.retry(t, "erase legacy counters", func() error { return f.DeleteAccount(ctx, "1") })
}

func TestLegacyCounterSubjects(t *testing.T) {
	f := setup(t, nil)
	q := request{Server: f.Server, tx: &repository{DB: f.db}, a: &account{subject: "member"}}
	if _, args := q.legacyCounterFilter(); len(args) != 3 {
		t.Fatal("queried an empty identifier")
	}
	q.a.loginIdentifier = strings.Repeat("x", 191)
	if _, args := q.legacyCounterFilter(); args[3] != "idn:sha256:"+emailHash(q.a.loginIdentifier) {
		t.Fatal("long identifier not normalized")
	}
}
