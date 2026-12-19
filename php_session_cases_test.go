//go:build integration && conformance

package lukk

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"maps"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stsepelin/lukk-go/internal/settings"
	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/cache"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
)

func replaySessionPolicy(t *testing.T, raw json.RawMessage) any {
	t.Helper()
	args := probeRead[[]json.RawMessage](t, raw)
	kind := probeRead[string](t, args[0])
	ctx := t.Context()
	switch kind {
	case "amrBounds":
		return []int{maxMethodBytes, maxMethodsJSON}
	case "missingKey":
		key, err := settings.SigningKey("HS256", func(string) (string, bool) { return "", false })
		if err != nil {
			t.Fatal(err)
		}
		cfg := testConfig()
		cfg.SigningKey = key
		if _, err := configure(cfg); err == nil {
			t.Fatal("empty signing key accepted")
		}
		return len(key.([]byte)) == 0
	case "emptyLogout":
		reader := &sessionLookupCount{}
		f := setup(t, func(c *Config) { c.RefreshTokens = reader })
		r := httptest.NewRequest("POST", "/auth/logout", nil)
		out := httptest.NewRecorder()
		f.h.ServeHTTP(out, r)
		if out.Code != 204 {
			t.Fatal("bodyless logout", out.Code)
		}
		return []any{reader.calls, len(out.Result().Cookies()) != 0}
	case "cacheGuard":
		production := probeRead[bool](t, args[1])
		var err error
		switch probeRead[string](t, args[2]) {
		case "ArrayStore":
			if production {
				_, err = NewCacheDenylist(cache.NewMemoryStore(), "api")
			} else {
				_, err = NewTestingCacheDenylist("api")
			}
		case "NullStore":
			_, err = NewCacheDenylist(cache.DiscardStore{}, "api")
		case "FileStore":
			// Laravel Go's persistent SQL store plays the role of PHP's file store.
			f := setup(t, nil)
			_, err = NewCacheDenylist(cache.NewDatabaseStore(f.db, "cache", f.db, "cache_locks"), "api")
		default:
			t.Fatal("unknown denylist store fixture")
		}
		return err == nil
	case "cacheChoice", "integerMarker", "emptyDenylist":
		store := &testCache{MemoryStore: cache.NewMemoryStore()}
		d, err := NewCacheDenylist(store, "api")
		if err != nil {
			t.Fatal(err)
		}
		lookup := func(d *CacheDenylist, id string) bool {
			found, err := d.Revoked(ctx, id, "")
			if err != nil {
				t.Fatal(err)
			}
			return found
		}
		switch kind {
		case "emptyDenylist":
			return []any{lookup(d, ""), store.batches}
		case "integerMarker":
			if err := d.cache.Put(ctx, denyKey("jti", "abc"), probeRead[int64](t, args[1]), time.Minute); err != nil {
				t.Fatal(err)
			}
			return lookup(d, "abc")
		default:
			if err := d.RevokeToken(ctx, "jti-1", time.Now().Add(time.Minute)); err != nil {
				t.Fatal(err)
			}
			shared, err := NewCacheDenylist(store, "api")
			if err != nil {
				t.Fatal(err)
			}
			other, err := NewTestingCacheDenylist("api")
			if err != nil {
				t.Fatal(err)
			}
			return []bool{lookup(shared, "jti-1"), lookup(other, "jti-1")}
		}
	case "statementSnapshot":
		if os.Getenv("LUKK_REPLAY_POSTGRES") != "1" || probeRead[string](t, args[1]) != "pgsql" {
			t.Fatal("missing disposable PostgreSQL replay database")
		}
		return replayStatementSnapshot(t, "postgres://lukk:lukk@127.0.0.1:55432/lukk_replay?sslmode=disable")
	case "lookupMiss", "noSessions", "invalidException":
		return replaySessionMiss(t, kind, args)
	case "claimRetention", "claimTime":
		return replayUnclaimedTime(t, kind, args)
	case "missingCreation":
		f := setup(t, nil)
		_, refresh := f.register(t)
		ctx := f.db.Context(ctx)
		if _, err := db.Exec(ctx, "UPDATE lukk_tokens SET created=NULL"); err != nil {
			t.Fatal(err)
		}
		_, record, err := f.cfg.RefreshTokens.FindByHash(ctx, f.GuardName(), f.refreshDigest(refresh))
		if err != nil {
			t.Fatal(err)
		}
		return record.Created == nil
	case "concurrentLogin":
		return replayLateLogin(t, probeRead[string](t, args[1]))
	case "primaryRead":
		return replayPrimaryRead(t, probeRead[string](t, args[1]))
	case "transaction":
		return replaySessionConnection(t, probeRead[string](t, args[1]))
	case "lifetime", "storedLifetime":
		return replayLifetime(t, kind, args)
	}
	t.Fatalf("unknown session policy %s", kind)
	return nil
}

type sessionLookupCount struct {
	DatabaseRefreshTokens
	calls int
}

func (s *sessionLookupCount) FindByHash(ctx context.Context, guard string, hash []byte) (models.Family, models.RefreshToken, error) {
	s.calls++
	return s.DatabaseRefreshTokens.FindByHash(ctx, guard, hash)
}

func replayLifetime(t *testing.T, kind string, args []json.RawMessage) any {
	t.Helper()
	f := setup(t, nil)
	ctx := f.db.Context(t.Context())
	if kind == "storedLifetime" {
		if _, err := db.Exec(ctx, "INSERT INTO lukk_issuance(family,guard_name,lifetime,access_until,expires) VALUES (?,?,?,?,?)", "existing", "api", probeRead[string](t, args[1]), f.nowAt.Unix()+60, f.nowAt.Unix()+60); err != nil {
			t.Fatal(err)
		}
	} else {
		f.cfg.Guard = probeRead[string](t, args[1])
		for _, entry := range probeRead[[][2]int64](t, args[2]) {
			f.cfg.AccessTTL = entry[0]
			f.nowAt = time.Unix(entry[1], 0)
			q := request{Server: f.Server}
			err := q.withTransaction(ctx, func() error { return q.recordIssuance(&family{ID: "replayed", GuardName: f.cfg.Guard}) })
			if (entry[0] <= 0) != (err != nil) {
				t.Fatalf("invalid lifetime handling: %v", err)
			}
		}
	}
	ttl, err := f.LongestAccessTTL(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if kind == "storedLifetime" {
		return ttl
	}
	values, err := db.Table("lukk_issuance").WhereEq("guard_name", f.cfg.Guard).OrderBy("lifetime").Pluck[int64](ctx, "lifetime")
	if err != nil {
		t.Fatal(err)
	}
	return []any{ttl, append([]int64{}, values...)}
}

func replaySessionMiss(t *testing.T, kind string, args []json.RawMessage) any {
	t.Helper()
	reads, writes := 0, 0
	var except string
	if kind == "invalidException" {
		except = probeRead[string](t, args[1])
	}
	excluded := false
	d := failureDatabase(t, func(query string, bindings []driver.NamedValue) error {
		for _, value := range bindings {
			if value.Value == except {
				excluded = true
			}
		}
		sql := strings.ToLower(query)
		if strings.HasPrefix(sql, "select") {
			reads++
		} else if strings.HasPrefix(sql, "update") {
			writes++
		}
		return nil
	})
	ctx := d.Context(t.Context())
	if kind == "lookupMiss" {
		s, err := NewWithDatabase(d, testConfig())
		if err != nil {
			t.Fatal(err)
		}
		// PHP's repository test starts after the unlocked preflight read.
		q := request{Server: s, now: s.now().Unix()}
		var reason string
		if err := q.withTransaction(ctx, func() error {
			var err error
			_, reason, err = q.rotate(s.refreshDigest("no-such-token"))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return []any{reason == "unknown", reads}
	}
	err := db.Transaction(ctx, func(ctx context.Context) error {
		return (DatabaseRefreshTokens{}).RevokeUserFamilies(ctx, "api", 1, except, 1)
	})
	if err != nil {
		t.Fatal(err)
	}
	if kind == "invalidException" {
		return reads > 0 && !excluded
	}
	return []int{reads, writes}
}

type sessionPublisher struct{ mintDuringRevocation }

func (d sessionPublisher) RevokeFamily(ctx context.Context, id string, until time.Time) error {
	if len(d.families) == 0 {
		return d.mintDuringRevocation.RevokeFamily(ctx, id, until)
	}
	return d.sharedRevocations.RevokeFamily(ctx, id, until)
}

func replayLateLogin(t *testing.T, method string) any {
	t.Helper()
	f := setup(t, nil)
	ctx := f.db.Context(t.Context())
	if _, err := db.Exec(ctx, "INSERT INTO lukk_users(id, password, handle) VALUES (1,X'01','one')"); err != nil {
		t.Fatal(err)
	}
	create := func(id string) models.Family {
		return models.Family{ID: id, GuardName: f.GuardName(), UserID: 1, Created: f.nowAt.Unix(), Expires: f.nowAt.Unix() + 600}
	}
	for _, id := range []string{"keep", "old"} {
		if err := f.cfg.RefreshTokens.CreateFamily(ctx, create(id)); err != nil {
			t.Fatal(err)
		}
	}
	d := sessionPublisher{mintDuringRevocation{newSessionDenylist(), create("late")}}
	f.cfg.Denylist = d
	except := ""
	if method == "except" {
		except = "keep"
	}
	if err := f.RevokeSessions(ctx, 1, except); err != nil {
		t.Fatal(err)
	}
	families, err := f.SessionsForSubject(ctx, "1")
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]bool{}
	for _, family := range families {
		states[family.ID] = family.Revoked != nil
	}
	return []any{slices.Sorted(maps.Keys(d.families)), states}
}

func replayPrimaryRead(t *testing.T, scope string) any {
	t.Helper()
	ctx := t.Context()
	dir := t.TempDir()
	writer := "sqlite://" + filepath.Join(dir, "writer.sqlite")
	reader := "sqlite://" + filepath.Join(dir, "reader.sqlite")
	for _, dsn := range []string{writer, reader} {
		d, err := Connect(dsn)
		if err != nil {
			t.Fatal(err)
		}
		err = MigrateDatabase(ctx, d)
		d.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	d, err := db.Open(db.Config{URL: writer, ReadHosts: []string{reader}, Sticky: config.NeverSticky}, sqlite.Driver)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	s, err := NewWithDatabase(d, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Register(ctx, "client", Registration{Email: "user@example.com", Name: "User", Password: "password", PasswordConfirmation: "password"})
	if err != nil {
		t.Fatal(err)
	}
	pair, err := s.StartSession(ctx, 1, []string{scope})
	if err != nil {
		t.Fatal(err)
	}
	f, _, err := s.cfg.RefreshTokens.FindByHash(d.Context(ctx), s.GuardName(), s.refreshDigest(pair.RefreshToken))
	if err != nil {
		t.Fatal(err)
	}
	count, err := db.SelectOne[int](d.Context(ctx), "SELECT count(*) FROM lukk_tokens")
	if err != nil {
		t.Fatal(err)
	}
	return []any{f.Scope, count}
}

type sessionConnectionProbe struct {
	DatabaseUsers
	expected *db.DB
	level    int
}

func (u *sessionConnectionProbe) FindByID(ctx context.Context, id int64) (models.User, error) {
	if u.expected.Within(ctx).InTransaction() {
		u.level = 1
	}
	return u.DatabaseUsers.FindByID(ctx, id)
}

// Pass in an unrelated default connection and observe the account lookup on
// the selected model connection, including the re-read during recovery.
func replaySessionConnection(t *testing.T, operation string) int {
	t.Helper()
	defaultConn := setup(t, nil)
	f := setup(t, func(c *Config) { c.TwoFactor = true })
	_, refresh := f.register(t)
	ctx := defaultConn.db.Context(t.Context())
	probe := &sessionConnectionProbe{expected: f.db}
	f.cfg.Users = probe
	var err error
	switch operation {
	case "rotate":
		_, err = f.RotateRefreshToken(ctx, refresh)
	case "revoke":
		err = f.RevokeSessions(ctx, 1, "")
	case "recovery":
		codes, e := f.GenerateRecoveryCodes(t.Context(), "1", 1)
		if e != nil {
			t.Fatal(e)
		}
		probe.level = 0
		ok, e := f.UseRecoveryCode(ctx, "1", codes[0])
		if e != nil || !ok {
			t.Fatal("recovery failed", e)
		}
	default:
		t.Fatal("unknown transaction fixture")
	}
	if err != nil {
		t.Fatal(err)
	}
	return probe.level
}

// Reproduce the PHP raw-SQL control case independently of Lukk's lock order.
// Wait for the second backend to actually block before inserting the successor.
func replayStatementSnapshot(t *testing.T, dsn string) bool {
	t.Helper()
	d, err := Connect(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx, cancel := context.WithTimeout(d.Context(t.Context()), 10*time.Second)
	defer cancel()
	exec := func(ctx context.Context, query string) {
		if _, err := db.Exec(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	exec(ctx, "CREATE TABLE session_snapshot (id text primary key, family_id text, revoked_at timestamptz null)")
	defer exec(d.Context(t.Context()), "DROP TABLE session_snapshot")
	exec(ctx, "INSERT INTO session_snapshot VALUES ('parent','famX',null)")
	mint, err := d.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer mint.Rollback(ctx)
	issuer := mint.Context(ctx)
	pid, err := db.SelectOne[int](issuer, "SELECT pg_backend_pid() FROM session_snapshot WHERE id='parent' FOR UPDATE")
	if err != nil {
		t.Fatal(err)
	}
	revoke, err := d.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer revoke.Rollback(ctx)
	defer cancel() // Release a blocked worker before rolling back its transaction.
	worker := revoke.Context(ctx)
	waiter, err := db.SelectOne[int](worker, "SELECT pg_backend_pid()")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := db.Exec(worker, "UPDATE session_snapshot SET revoked_at=now() WHERE family_id='famX' AND revoked_at IS NULL")
		done <- err
	}()
	poll := time.NewTicker(5 * time.Millisecond)
	defer poll.Stop()
	for {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case err := <-done:
			t.Fatal("revoke did not wait for issuance", err)
		case <-poll.C:
		}
		blocked, err := db.SelectOne[bool](issuer, "SELECT ?::integer=ANY(pg_blocking_pids(?::integer))", pid, waiter)
		if err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
	}
	exec(issuer, "INSERT INTO session_snapshot VALUES ('successor','famX',null)")
	if err := mint.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := revoke.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	survived, err := db.SelectOne[bool](ctx, "SELECT revoked_at IS NULL FROM session_snapshot WHERE id='successor'")
	if err != nil {
		t.Fatal(err)
	}
	return survived
}

// An unclaimed marker in Go is the creation time on a family without a
// claimed timestamp. Compare retention at the two pruning boundaries. PHP
// evicts its cache marker automatically while Go prunes expired families.
func replayUnclaimedTime(t *testing.T, kind string, args []json.RawMessage) any {
	t.Helper()
	f := setup(t, func(c *Config) { c.ClaimSeconds = 120 })
	_, token := f.register(t)
	ctx := f.db.Context(t.Context())
	issuedAt := func() any {
		fam, _, err := f.cfg.RefreshTokens.FindByHash(ctx, f.GuardName(), f.refreshDigest(token))
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			t.Fatal(err)
		}
		if fam.Claimed != nil || fam.Scope != nil {
			t.Fatal("expected an unclaimed session")
		}
		return fam.Created
	}
	if kind == "claimTime" {
		if _, err := db.Exec(ctx, "UPDATE lukk_families SET created=?", probeRead[string](t, args[1])); err != nil {
			t.Fatal(err)
		}
		return issuedAt()
	}
	now := probeRead[int64](t, args[1])
	ttl := probeRead[int64](t, args[2])
	if _, err := db.Exec(ctx, "UPDATE lukk_families SET created=?,expires=?", now, now+ttl); err != nil {
		t.Fatal(err)
	}
	var retained []any
	for _, cutoff := range []int64{now, now + 1} {
		if err := f.cfg.RefreshTokens.PruneExpired(ctx, cutoff); err != nil {
			t.Fatal(err)
		}
		retained = append(retained, issuedAt())
	}
	return retained
}
