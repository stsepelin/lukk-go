//go:build integration

package lukk

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/db"
	"go.laravel.com/db/mysql"
	"go.laravel.com/db/postgres"
	"modernc.org/sqlite"
)

// failureDatabase runs real migrations and transactions on an isolated
// SQLite database. Only the selected operation fails, so tests can check
// the committed state after a partial sequence of writes.
func failureDatabase(t *testing.T, fail func(string, []driver.NamedValue) error) *db.DB {
	t.Helper()
	connector, err := sqlite.NewConnector(":memory:?_pragma=foreign_keys(1)&_txlock=immediate&_dqs=0")
	if err != nil {
		t.Fatal(err)
	}
	c := &failureConnector{Connector: connector}
	pool := sql.OpenDB(c)
	pool.SetMaxOpenConns(1)
	t.Cleanup(func() { pool.Close() })
	d, err := wrap(pool)
	if err != nil {
		t.Fatal(err)
	}
	if err = MigrateDatabase(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	c.fail = fail
	return d
}

type failureConnector struct {
	driver.Connector
	fail func(string, []driver.NamedValue) error
}

func (c *failureConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &failureConn{conn, c}, nil
}

type failureConn struct {
	driver.Conn
	c *failureConnector
}

func (c *failureConn) check(query string, args []driver.NamedValue) error {
	if c.c.fail != nil {
		return c.c.fail(query, args)
	}
	return nil
}
func (c *failureConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	fault := c.check(query, args)
	count, unsupported := fault.(unavailableCount)
	if fault != nil && !unsupported {
		return nil, fault
	}
	result, err := c.Conn.(driver.ExecerContext).ExecContext(ctx, query, args)
	if err == nil && unsupported {
		return uncountedResult{result, count.error}, nil
	}
	return result, err
}
func (c *failureConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if err := c.check(query, args); err != nil {
		return nil, err
	}
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, query, args)
}
func (c *failureConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if err := c.check("BEGIN", nil); err != nil {
		return nil, err
	}
	tx, err := c.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &failureTx{tx, c}, nil
}

type failureTx struct {
	driver.Tx
	conn *failureConn
}

func (tx *failureTx) Commit() error {
	if err := tx.conn.check("COMMIT", nil); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	return tx.Tx.Commit()
}

func (tx *failureTx) Rollback() error {
	return errors.Join(tx.Tx.Rollback(), tx.conn.check("ROLLBACK", nil))
}

func TestDatabaseFailures(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	if err := Migrate(ctx, nil); err == nil {
		t.Fatal("migrated a nil pool")
	}
	if err := Prune(ctx, nil); err == nil {
		t.Fatal("pruned a nil pool")
	}
	pool, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err = Migrate(ctx, pool); err == nil {
		t.Fatal("migration must require foreign keys")
	}
	if _, err = pool.ExecContext(ctx, "PRAGMA foreign_keys=ON"); err != nil {
		t.Fatal(err)
	}
	if err = Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if err = Prune(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if err = pool.Close(); err != nil {
		t.Fatal(err)
	}
	if err = Migrate(ctx, pool); err == nil {
		t.Fatal("migrated a closed pool")
	}

	offline := errors.New("offline")
	d := failureDatabase(t, func(query string, _ []driver.NamedValue) error {
		if query == "BEGIN" {
			return offline
		}
		return nil
	})
	s, err := NewWithDatabase(d, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.PruneWithReport(ctx, 1); !errors.Is(err, offline) {
		t.Fatal(err)
	}
}

// unavailableCount lets a real write succeed but makes reading the affected
// row count fail. The caller must not guess whether one row changed.
type unavailableCount struct{ error }
type uncountedResult struct {
	driver.Result
	err error
}

func (r uncountedResult) RowsAffected() (int64, error) { return 0, r.err }

// Record the PostgreSQL locking queries without connecting to a running
// server. The engine suite exercises the same queries on real PostgreSQL.
type postgresRecorder struct {
	driver.Connector
	last string
}

func (c *postgresRecorder) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &postgresConn{conn, c}, nil
}

type postgresConn struct {
	driver.Conn
	recorder *postgresRecorder
}

func (c *postgresConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.recorder.last = query
	if strings.Contains(query, "information_schema.tables") {
		return c.Conn.(driver.QueryerContext).QueryContext(ctx, "SELECT 1", nil)
	}
	return nil, errCapturedQuery
}

var errCapturedQuery = errors.New("query captured")

type postgresTestDriver struct {
	db.Driver
	recorder *postgresRecorder
}

func (d postgresTestDriver) Open(db.Config) (*sql.DB, db.Dialect, error) {
	return sql.OpenDB(d.recorder), db.Postgres, nil
}

func TestPostgresRowLocks(t *testing.T) {
	t.Parallel()
	connector, err := sqlite.NewConnector(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	r := &postgresRecorder{Connector: connector}
	d, err := db.Open(db.Config{URL: "postgres://fixture"}, postgresTestDriver{postgres.Driver, r})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := d.Context(t.Context())
	s := &Server{db: d}
	tx, err := s.begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	const q = "SELECT id FROM lukk_families WHERE user_id=? AND guard_name=?"
	var id string
	if err := tx.locked(q, 1, "api").Scan(&id); !errors.Is(err, errCapturedQuery) || r.last != "SELECT id FROM lukk_families WHERE user_id=$1 AND guard_name=$2 FOR UPDATE" {
		t.Fatal("wrong native query", r.last, err)
	}
	if _, err := selectRecord[string](tx.ctx, forUpdate(tx.ctx, q), 1, "api"); !errors.Is(err, errCapturedQuery) || r.last != "SELECT id FROM lukk_families WHERE user_id=$1 AND guard_name=$2 FOR UPDATE" {
		t.Fatal("wrong Laravel query", r.last, err)
	}
	if _, err := pruneTokens(tx.ctx, 123); !errors.Is(err, errCapturedQuery) || !strings.HasSuffix(strings.ToLower(r.last), "for update") {
		t.Fatal("pruning did not lock the selected families", r.last, err)
	}
}

func TestDeleteOneRejectsWriteFailure(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	tx, err := f.begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := tx.deleteOne("DELETE FROM missing_table"); err == nil || errors.Is(err, sql.ErrNoRows) {
		t.Fatal("failed delete was treated as a miss", err)
	}
}

func TestEmptyPruneBatchStopsReading(t *testing.T) {
	t.Parallel()
	for name, run := range map[string]func(context.Context) (int64, error){
		"lukk_families": func(ctx context.Context) (int64, error) { return pruneTokens(ctx, 42) },
		"lukk_users": func(ctx context.Context) (int64, error) {
			return pruneHostCredentials(ctx, memberUsers(), func() *db.Query { return db.Table("lukk_credentials") })
		},
	} {
		t.Run(name, func(t *testing.T) {
			reads := 0
			d := failureDatabase(t, func(query string, _ []driver.NamedValue) error {
				if strings.Contains(strings.ToLower(strings.ReplaceAll(query, "\"", "")), "from "+name) {
					reads++
					if reads > 1 {
						return errors.New("repeated empty batch")
					}
				}
				return nil
			})
			if n, err := run(d.Context(t.Context())); err != nil || n != 0 || reads != 1 {
				t.Fatal(n, err, reads)
			}
		})
	}
}

func TestSharedDirectoryUsesExistingTransaction(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { c.Users = memberUsers() })
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	tx, err := f.begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if tx.directory != nil || !db.InTransaction(tx.source.context(tx.ctx)) {
		t.Fatal("host directory opened a second transaction")
	}
}

// Capture the arguments before the SQLite connector can execute dialect-specific SQL.
type dialectRecorder struct {
	db.Driver
	dialect   db.Dialect
	connector driver.Connector
}

func (d dialectRecorder) Open(db.Config) (*sql.DB, db.Dialect, error) {
	return sql.OpenDB(d.connector), d.dialect, nil
}

func TestMySQLWriterQueries(t *testing.T) {
	t.Parallel()
	for name, dialect := range map[string]db.Dialect{"mysql": db.MySQL, "mariadb": db.MariaDB} {
		t.Run(name, func(t *testing.T) {
			base, err := sqlite.NewConnector(":memory:")
			if err != nil {
				t.Fatal(err)
			}
			var query string
			var args []driver.NamedValue
			recorder := &failureConnector{Connector: base, fail: func(sql string, values []driver.NamedValue) error {
				query, args = sql, values
				return errCapturedQuery
			}}
			d, err := db.Open(db.Config{URL: "mysql://fixture"}, dialectRecorder{mysql.Driver, dialect, recorder})
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			ctx := d.Context(t.Context())
			s := &Server{db: d}
			q := request{Server: s, now: 100}
			tx := &repository{DB: d, ctx: ctx, server: s}
			_, err = q.reserveLimit(tx, "login:user", 3, 1)
			if !errors.Is(err, errCapturedQuery) || !strings.Contains(query, "ON DUPLICATE KEY UPDATE") || len(args) != 8 || args[2].Value != int64(160) || args[7].Value != int64(160) {
				t.Fatal(query, args, err)
			}
			if err = recordDenial(ctx, []byte("token"), 120); !errors.Is(err, errCapturedQuery) || !strings.Contains(query, "ON DUPLICATE KEY UPDATE") {
				t.Fatal(query, err)
			}
			if _, err = (DatabaseRefreshTokens{}).CountLive(ctx, "family"); !errors.Is(err, errCapturedQuery) || !strings.Contains(query, "FOR UPDATE") {
				t.Fatal(query, err)
			}
			if _, err = (DatabasePasskeys{}).Store(ctx, models.Passkey{}); !errors.Is(err, errCapturedQuery) || strings.Contains(query, "ON CONFLICT") {
				t.Fatal(query, err)
			}
		})
	}
}

func TestSnapshotRetryLimits(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	ctx := f.db.Context(t.Context())
	if !canRetrySnapshot(ctx, f.db, 2, "1020") || canRetrySnapshot(ctx, f.db, 3, "1020") || canRetrySnapshot(ctx, f.db, 1, "1213") {
		t.Fatal("wrong conflict code or retry limit")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if canRetrySnapshot(canceled, f.db, 1, "1020") {
		t.Fatal("retry after cancellation")
	}
	tx, err := f.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if canRetrySnapshot(ctx, tx, 1, "1020") || canRetrySnapshot(tx.Context(ctx), f.db, 1, "1020") {
		t.Fatal("retry inside a caller-owned transaction")
	}
}
