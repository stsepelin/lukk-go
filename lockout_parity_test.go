//go:build integration

package lukk

import (
	"cmp"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/db"
)

// PHP DatabaseLockoutRepositoryTest exercises the release boundary down
// to the half-second, including manual-only locks and competing releases.
func TestDatabaseLockoutParity(t *testing.T) {
	t.Parallel()
	checkDatabaseLockoutParity(t, setup(t, nil).db)
}

func checkDatabaseLockoutParity(t *testing.T, d *db.DB) {
	t.Helper()
	ctx := d.Context(t.Context())
	cfg := testConfig()
	cfg.LockoutAttempts = 3
	cfg.ReleaseAfter = 30
	cfg.RateMultiplier = 100
	var releases []Event
	cfg.Hooks.OnEvent = func(_ context.Context, e Event) {
		if e.Kind == AccountReleased {
			releases = append(releases, e)
		}
	}
	s, err := NewWithDatabase(d, cfg)
	if err != nil {
		t.Fatal(err)
	}
	const email = "lockout-parity@example.test"
	user, err := s.Register(ctx, "lockout", Registration{Name: "Ada", Email: email, Password: "password", PasswordConfirmation: "password"})
	if err != nil || user.Pair == nil {
		t.Fatal("registration", err)
	}
	p, err := s.ClaimSession(ctx, user.Pair.AccessToken)
	if err != nil || p == nil {
		t.Fatal("subject", err)
	}
	subject := strconv.FormatInt(p.ID, 10)
	key := LockoutSubject{Guard: "api", Purpose: "confirm", UserID: p.ID}
	store := DatabaseLockouts{}
	now := time.Now().Truncate(time.Second)
	s.now = func() time.Time { return now }
	stamp := now.Unix()
	seed := func(k LockoutSubject, at *int64) models.Lockout {
		t.Helper()
		row := models.Lockout{Attempts: 1, FirstFailed: &stamp, LastFailed: stamp, Locked: at}
		if err := store.RecordFailure(ctx, k, row); err != nil {
			t.Fatal(err)
		}
		return row
	}
	seed(key, nil)
	if result, err := s.releaseLockout(ctx, subject, key.Purpose); err != nil || !result.cleared || result.held || len(releases) != 0 {
		t.Fatal("clearing a typo announced a release", result, releases, err)
	}
	for _, tc := range []struct {
		after int64
		age   time.Duration
		held  bool
	}{
		{0, time.Hour, true}, {1, 2 * time.Second, false}, {1, 0, true},
		{30, 29500 * time.Millisecond, true}, {30, 30 * time.Second, true}, {30, 30500 * time.Millisecond, false}, {30, 31 * time.Second, false},
	} {
		now = time.Unix(stamp, 0).Add(tc.age)
		s.cfg.ReleaseAfter = tc.after
		seed(key, &stamp)
		if lockoutActive(&stamp, now, tc.after) != tc.held {
			t.Fatal("release and authentication disagree", tc)
		}
		releases = nil
		result, err := s.releaseLockout(ctx, subject, key.Purpose)
		if err != nil || !result.cleared || result.held != tc.held || (len(releases) == 1) != tc.held || len(releases) > 1 {
			t.Fatalf("release after=%d age=%v got %+v and %v: %v", tc.after, tc.age, result, releases, err)
		}
		if tc.held && (releases[0].Subject != subject || releases[0].Purpose != "confirm" || releases[0].Guard != "api") {
			t.Fatal("wrong release", releases)
		}
		releases = nil
		if result, err := s.releaseLockout(ctx, subject, key.Purpose); err != nil || result.cleared || len(releases) != 0 {
			t.Fatal("duplicate release", result, releases, err)
		}
	}
	// Decide deletion against the actual row at write time. Reproduce the
	// two interleavings without timing sleeps or dialect-specific triggers.
	for _, age := range []int64{0, 30, 3600} {
		observed := seed(key, nil)
		late := stamp - age
		held := seed(key, &late)
		if removed, err := deleteCounter(ctx, key, observed); err != nil || removed.Attempts != 0 {
			t.Fatal("deleted a late lock", removed, err)
		}
		if row, err := store.Find(ctx, key); err != nil || row.Locked == nil || *row.Locked != late {
			t.Fatal("lost late lock", err)
		}
		if err := store.Release(ctx, key); err != nil {
			t.Fatal(err)
		}
		if removed, err := deleteCounter(ctx, key, held); err != nil || removed.Locked != nil {
			t.Fatal("announced competing release", err)
		}
	}
	seed(key, nil)
	other := key
	other.Guard, other.Purpose = "staff", "staff:confirm"
	seed(other, nil)
	for _, guard := range []string{"", "api", "staff"} {
		rows, err := store.Summaries(ctx, guard, p.ID, nil)
		if err != nil || len(rows) != 1 || rows[0].Attempts != 1 || rows[0].Purpose != guardPurpose(cmp.Or(guard, "api"), "confirm") {
			t.Fatal("guard leakage", guard, rows, err)
		}
	}
	if err := store.Forget(ctx, p.ID, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Find(ctx, key); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("retained default counter", err)
	}
	if _, err := store.Find(ctx, other); err != nil {
		t.Fatal("cleared other guard", err)
	}
	if err := store.Release(ctx, other); err != nil {
		t.Fatal(err)
	}
	// The final successful verdict may arrive after a concurrent failure
	// locked both reserved counters. Each lock must be announced exactly once.
	now = time.Unix(stamp, 0)
	identifier := (&request{Server: s}).identifierSubject(email)
	s.cfg.Hooks.AuthenticateUsing = func(context.Context, string, string) (int64, error) {
		seed(LockoutSubject{Guard: "api", UserID: p.ID, Purpose: "login"}, &stamp)
		seed(identifier, &stamp)
		return p.ID, nil
	}
	releases = nil
	if result, err := s.Attempt(ctx, "lockout", email, "password"); err != nil || result.Pair == nil {
		t.Fatal("login", err)
	}
	if len(releases) != 2 || releases[0].Subject != "idn:sha256:"+emailHash(email) || releases[1].Subject != "id:"+subject {
		t.Fatal("missing reserved releases", releases)
	}
	s.cfg.Hooks.AuthenticateUsing = nil
	// Temporarily unpublish both optional tables in the disposable database.
	// Explicit authentication, unlike cleanup, must still fail closed.
	exec := func(query string) {
		t.Helper()
		if _, err := db.Exec(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	verified := false
	s.cfg.Hooks.AuthenticateUsing = func(context.Context, string, string) (int64, error) {
		verified = true
		exec("ALTER TABLE lukk_lockouts RENAME TO unpublished_accounts")
		return p.ID, nil
	}
	if result, err := s.Attempt(ctx, "lockout", email, "password"); !verified || err == nil || result.Pair != nil {
		t.Fatal("issued a session without the reserved store", err)
	}
	defer exec("ALTER TABLE unpublished_accounts RENAME TO lukk_lockouts")
	s.cfg.Hooks.AuthenticateUsing = nil
	for _, table := range []string{"accounts", "identifiers"} {
		if table == "identifiers" {
			exec("ALTER TABLE lukk_identifier_locks RENAME TO unpublished_identifiers")
			defer exec("ALTER TABLE unpublished_identifiers RENAME TO lukk_identifier_locks")
		}
		if result, err := s.Attempt(ctx, "lockout", email, "password"); err == nil || result.Pair != nil {
			t.Fatal("allowed login without " + table)
		}
	}
	for _, k := range []LockoutSubject{key, identifier} {
		if err := store.RecordFailure(ctx, k, models.Lockout{Attempts: 1}); err != nil {
			t.Fatal(err)
		}
		if err := store.Release(ctx, k); err != nil {
			t.Fatal(err)
		}
	}
	if rows, err := store.Summaries(ctx, "api", p.ID, identifier.IdentifierDigest); err != nil || len(rows) > 0 {
		t.Fatal("missing counters", rows, err)
	}
	if err := store.Forget(ctx, p.ID, identifier.IdentifierDigest); err != nil {
		t.Fatal(err)
	}
	if err := store.Prune(ctx, stamp); err != nil {
		t.Fatal(err)
	}
}

func TestLockoutAvailableIn(t *testing.T) {
	t.Parallel()
	stamp := int64(100)
	for _, tc := range []struct{ age, seconds int64 }{{-10, 20}, {0, 30}, {10, 20}, {30, 0}, {70, 0}} {
		if got, ok := lockoutAvailableIn(&stamp, time.Unix(stamp+tc.age, 0), 30); !ok || got != tc.seconds {
			t.Fatal(tc.age, got, ok)
		}
	}
	if _, ok := lockoutAvailableIn(nil, time.Now(), 30); ok {
		t.Fatal("unlocked retry hint")
	}
	if _, ok := lockoutAvailableIn(&stamp, time.Now(), 0); ok {
		t.Fatal("manual lock retry hint")
	}
}

func TestLockoutCounterQueries(t *testing.T) {
	t.Parallel()
	var queries []string
	d := failureDatabase(t, func(query string, _ []driver.NamedValue) error {
		queries = append(queries, strings.ToLower(query))
		return nil
	})
	ctx := d.Context(t.Context())
	s, err := NewWithDatabase(d, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	f := serveFixture(t, s)
	f.register(t)
	store := DatabaseLockouts{}
	row := models.Lockout{Attempts: 1, FirstFailed: new(f.nowAt.Unix()), LastFailed: f.nowAt.Unix()}
	// A stored empty digest must not become a shared bucket for callers.
	if _, err := db.Exec(ctx, "INSERT INTO lukk_identifier_locks(subject,attempts,last_failed) VALUES(?,2,?)", []byte{}, row.LastFailed); err != nil {
		t.Fatal(err)
	}
	queries = nil
	for _, key := range []LockoutSubject{{}, {IdentifierDigest: []byte{}}} {
		if _, err := store.Find(ctx, key); !errors.Is(err, sql.ErrNoRows) {
			t.Fatal(err)
		}
		if got, err := store.Lock(ctx, key, row.LastFailed); err != nil || got.Attempts != 0 {
			t.Fatal(got, err)
		}
		if err := store.RecordFailure(ctx, key, row); err != nil {
			t.Fatal(err)
		}
		if err := store.StoreAttempt(ctx, key, row); err != nil {
			t.Fatal(err)
		}
		if err := store.Release(ctx, key); err != nil {
			t.Fatal(err)
		}
		if err := store.Forget(ctx, 0, key.IdentifierDigest); err != nil {
			t.Fatal(err)
		}
		if rows, err := store.Summaries(ctx, "api", 0, key.IdentifierDigest); err != nil || len(rows) > 0 {
			t.Fatal(rows, err)
		}
	}
	if len(queries) != 0 {
		t.Fatal("queried empty counter", queries)
	}
	for _, key := range []LockoutSubject{{UserID: 1, Purpose: "login"}, (&request{Server: s}).identifierSubject("user@example.com")} {
		queries = nil
		if err := store.Release(ctx, key); err != nil {
			t.Fatal(err)
		}
		if len(queries) > 2 || strings.Contains(strings.Join(queries, " "), "delete") {
			t.Fatal("release miss issued writes", queries)
		}
		row.Attempts = 1
		for range 2 {
			queries = nil
			if _, err := store.Lock(ctx, key, row.LastFailed); err != nil {
				t.Fatal(err)
			}
			if err := store.RecordFailure(ctx, key, row); err != nil {
				t.Fatal(err)
			}
			if row.Attempts == 2 && strings.Contains(strings.Join(queries, " "), "insert") {
				t.Fatal("insert on existing counter", queries)
			}
			row.Attempts++
		}
		if got, err := store.Find(ctx, key); err != nil || got.Attempts != 2 {
			t.Fatal(got, err)
		}
	}
}

func TestLockoutCounterPruning(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { c.LockoutAttempts = 2; c.ReleaseAfter = 1 })
	f.register(t)
	ctx := f.db.Context(t.Context())
	store := DatabaseLockouts{}
	seed := func(purpose string, age time.Duration, held bool) {
		t.Helper()
		last := f.nowAt.Add(-age).Unix()
		row := models.Lockout{Attempts: 1, FirstFailed: &last, LastFailed: last}
		if held {
			row.Locked = &last
		}
		if err := store.RecordFailure(ctx, LockoutSubject{UserID: 1, Purpose: purpose}, row); err != nil {
			t.Fatal(err)
		}
	}
	prune := func(days int, want int64) {
		t.Helper()
		report, err := f.PruneWithReport(ctx, days)
		if err != nil || report.Lockouts != want {
			t.Fatal(days, report.Lockouts, want, err)
		}
	}
	seed("login", 40*24*time.Hour, false)
	seed("confirm", 48*time.Hour, false)
	prune(30, 1)
	seed("confirm", 12*time.Hour, false)
	prune(0, 0)
	seed("confirm", 36*time.Hour, false)
	prune(1, 1)
	seed("login", 5*time.Second, true)
	seed("confirm", 0, true)
	prune(30, 1)
	f.cfg.ReleaseAfter = 0
	f.nowAt = f.nowAt.Add(400 * 24 * time.Hour)
	prune(30, 0)
	if row, err := store.Find(ctx, LockoutSubject{UserID: 1, Purpose: "confirm"}); err != nil || row.Locked == nil {
		t.Fatal("manual lock was swept", err)
	}
}

func TestLockoutLegacyNullTimestamps(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	f.register(t)
	ctx := f.db.Context(t.Context())
	for _, statement := range []string{
		"ALTER TABLE lukk_lockouts RENAME TO unpublished_accounts",
		"CREATE TABLE lukk_lockouts(purpose TEXT,subject TEXT,guard TEXT,attempts TEXT,created_at TIMESTAMP,updated_at TIMESTAMP,locked_at TIMESTAMP)",
		"INSERT INTO lukk_lockouts(purpose,subject,guard,attempts) VALUES('login','id:1','api','1')",
	} {
		if _, err := db.Exec(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	export, err := f.ExportAccount(ctx, "1")
	if err != nil {
		t.Fatal(err)
	}
	rows := export["lockouts"].([]object)
	if len(rows) != 1 || len(rows[0]) != 5 || rows[0]["attempts"] != 1 || rows[0]["purpose"] != "login" || rows[0]["first_failed_at"] != nil || rows[0]["last_failed_at"] != nil || rows[0]["locked_at"] != nil {
		t.Fatal("unexpected legacy counter", rows)
	}
}
