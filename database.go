package lukk

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/stsepelin/lukk-go/database/migrations"
	"go.laravel.com/db"
	"go.laravel.com/db/mysql"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
)

// Connect opens a Laravel Go connection using the supplied database URL.
func Connect(url string) (*db.DB, error) {
	return db.Open(db.Config{URL: url}, sqlite.Driver, postgres.Driver, mysql.Driver)
}

// sqlitePool retains compatibility with callers supplying an existing SQLite pool.
type sqlitePool struct {
	db.Driver
	pool *sql.DB
}

func (p sqlitePool) Open(db.Config) (*sql.DB, db.Dialect, error) { return p.pool, db.SQLite, nil }
func wrap(pool *sql.DB) (*db.DB, error) {
	if pool == nil {
		return nil, errors.New("database is required")
	}
	return db.Open(db.Config{URL: "sqlite::memory:"}, sqlitePool{sqlite.Driver, pool})
}

func Migrate(ctx context.Context, pool *sql.DB) error {
	d, err := wrap(pool)
	if err != nil {
		return err
	}
	return MigrateDatabase(ctx, d)
}

func MigrateDatabase(ctx context.Context, d *db.DB) error {
	if d.Dialect() == db.SQLite {
		var enabled int
		if err := d.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&enabled); err != nil {
			return err
		}
		if enabled != 1 {
			return errors.New("lukk requires SQLite foreign keys enabled on every connection")
		}
	}
	_, err := (db.Migrator{DB: d, Migrations: migrations.All()}).Migrate(ctx)
	return err
}

func Prune(ctx context.Context, pool *sql.DB) error {
	d, err := wrap(pool)
	if err != nil {
		return err
	}
	return prune(ctx, d, time.Now(), 30)
}

func prune(ctx context.Context, d *db.DB, now time.Time, days int) error {
	s := Server{db: d, cfg: Config{RefreshTokens: DatabaseRefreshTokens{}, Passkeys: DatabasePasskeys{}, Lockouts: DatabaseLockouts{}}, now: func() time.Time { return now }}
	return s.Prune(ctx, days)
}

// repository binds all reads and writes to the same transaction, including
// framework model queries made by extension hooks using its context.
type repository struct {
	*db.DB
	ctx       context.Context
	server    *Server
	source    hostSource
	directory *db.DB
	resets    *db.DB
}

func (s *Server) beginLocal(ctx context.Context) (*repository, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return &repository{DB: tx, ctx: tx.Context(s.passkeyContext(ctx)), server: s}, nil
}

func (s *Server) begin(ctx context.Context) (*repository, error) {
	r, err := s.beginLocal(ctx)
	if err != nil {
		return nil, err
	}
	if host, ok := s.cfg.Users.(hostAccounts); ok {
		r.source = host.directory()
		remote := r.source.context(r.ctx)
		// Within preserves the local transaction for the same pool.
		if !db.InTransaction(remote) {
			r.directory, err = db.From(remote).Begin(remote)
			if err != nil {
				return nil, errors.Join(err, r.Rollback())
			}
			r.ctx = context.WithValue(r.ctx, r.source, r.directory)
		}
	}
	return r, nil
}

// Match PHP's nested transactions. Action errors roll back all writers.
// A failure between commits cannot undo an earlier commit.
func (tx *repository) Commit() error {
	// Spend a remote reset before publishing a password change. A late
	// commit failure can require a new link but cannot make it reusable.
	if tx.resets != nil {
		if err := tx.resets.Commit(tx.resets.Context(tx.ctx)); err != nil {
			return err
		}
	}
	if tx.directory != nil {
		if err := tx.directory.Commit(tx.directory.Context(tx.ctx)); err != nil {
			return err
		}
	}
	return tx.DB.Commit(tx.ctx)
}
func (tx *repository) Rollback() error {
	var err error
	if tx.resets != nil {
		err = tx.resets.Rollback(tx.resets.Context(tx.ctx))
	}
	if tx.directory != nil {
		err = errors.Join(err, tx.directory.Rollback(tx.directory.Context(tx.ctx)))
	}
	return errors.Join(err, tx.DB.Rollback(tx.ctx))
}
func (tx *repository) Exec(query string, args ...any) (sql.Result, error) {
	return tx.DB.Exec(tx.ctx, query, args...)
}
func (tx *repository) QueryRow(query string, args ...any) *sql.Row {
	return tx.QueryRowContext(tx.ctx, bind(tx.DB, query), args...)
}
func (tx *repository) locked(query string, args ...any) *sql.Row {
	if tx.Dialect() != db.SQLite {
		query += " FOR UPDATE"
	}
	return tx.QueryRow(query, args...)
}
func mysqlDialect(d db.Dialect) bool { return d == db.MySQL || d == db.MariaDB }
func (tx *repository) mysql() bool   { return mysqlDialect(tx.Dialect()) }
func (tx *repository) deleteOne(query string, args ...any) error {
	result, err := tx.Exec(query, args...)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return err
}

// QueryContext and QueryRowContext use driver placeholders. All repository
// queries are static SQL with no question marks in literals or comments.
func bind(d *db.DB, query string) string {
	if d.Dialect() != db.Postgres {
		return query
	}
	var out strings.Builder
	for i, part := range strings.Split(query, "?") {
		if i > 0 {
			out.WriteByte('$')
			out.WriteString(strconv.Itoa(i))
		}
		out.WriteString(part)
	}
	return out.String()
}
func (s *Server) row(ctx context.Context, query string, args ...any) *sql.Row {
	return s.db.Writer().QueryRowContext(ctx, bind(s.db, query), args...)
}

// Normalize Laravel's not-found result at the storage boundary.
func selectRecord[T any](ctx context.Context, query string, args ...any) (T, error) {
	v, err := db.SelectOne[T](db.Writer(ctx), query, args...)
	if db.IsNotFound(err) {
		err = sql.ErrNoRows
	}
	return v, err
}
func forUpdate(ctx context.Context, query string) string {
	if db.From(ctx).Dialect() != db.SQLite {
		return query + " FOR UPDATE"
	}
	return query
}

// A provisional lookup may be replayed until the first external write.
// The marker is consumed at the transaction boundary, never returned
// to the caller or interpreted as a retry of a commit or rollback error.
type snapshotRead struct{ error }

func (e snapshotRead) Unwrap() error { return e.error }

// MariaDB rolls back the entire transaction on ER_CHECKREAD (1020).
// Its driver does not classify this as a deadlock. Retry a fresh local
// transaction only, never a savepoint in a caller-owned transaction.
func retrySnapshot[T any](ctx context.Context, d *db.DB, run func() (T, error)) (T, error) {
	for attempt := 1; ; attempt++ {
		value, err := run()
		read, ok := err.(snapshotRead)
		if !ok {
			return value, err
		}
		if !canRetrySnapshot(ctx, d, attempt, mysql.Driver.Code(read.error)) {
			return value, read.error
		}
	}
}

func canRetrySnapshot(ctx context.Context, d *db.DB, attempt int, code string) bool {
	return code == "1020" && attempt < 3 && ctx.Err() == nil && !d.InTransaction() && !db.InTransaction(ctx)
}
