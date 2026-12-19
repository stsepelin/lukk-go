package lukk

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/db"
)

// LockoutSubject identifies one counter, either a guard-specific identifier
// digest, or a numeric account and its guard-qualified purpose.
type LockoutSubject struct {
	Guard            string
	UserID           int64
	Purpose          string
	IdentifierDigest []byte
}

// LockoutRepository persists counters. Lock must serialize a missing
// identifier as well as an existing one. The caller locks the user before
// account counters and owns expiry policy, thresholds and event delivery.
type LockoutRepository interface {
	Find(context.Context, LockoutSubject) (models.Lockout, error)
	Lock(ctx context.Context, key LockoutSubject, now int64) (models.Lockout, error)
	RecordFailure(context.Context, LockoutSubject, models.Lockout) error
	Release(context.Context, LockoutSubject) error
	Summaries(ctx context.Context, guard string, uid int64, identifierDigest []byte) ([]models.Lockout, error)
	// Forget erases only the purposes belonging to ErasureGuard(ctx).
	Forget(ctx context.Context, uid int64, identifierDigest []byte) error
	Prune(ctx context.Context, before int64) error
}
type DatabaseLockouts struct{}

func (key LockoutSubject) empty() bool {
	if key.IdentifierDigest != nil {
		return len(key.IdentifierDigest) == 0
	}
	return key.UserID <= 0
}

// Optional reporting and cleanup can run before the lockout tables are
// published. Authentication still requires Find, Lock and StoreAttempt to
// succeed on the configured store.
func (key LockoutSubject) published(ctx context.Context) (bool, error) {
	if key.empty() {
		return false, nil
	}
	table := "lukk_lockouts"
	if key.IdentifierDigest != nil {
		table = "lukk_identifier_locks"
	}
	return db.From(ctx).Schema().HasTable(ctx, table)
}

func readLockout(ctx context.Context, key LockoutSubject, lock bool) (models.Lockout, error) {
	if key.empty() {
		return models.Lockout{}, sql.ErrNoRows
	}
	const columns = "attempts,first_failed,last_failed,locked"
	query := "SELECT " + columns + " FROM lukk_lockouts WHERE user_id=? AND purpose=?"
	args := []any{key.UserID, key.Purpose}
	if key.IdentifierDigest != nil {
		query = "SELECT " + columns + " FROM lukk_identifier_locks WHERE subject=?"
		args = []any{key.IdentifierDigest}
	}
	if lock {
		query = forUpdate(ctx, query)
	}
	row, err := selectRecord[models.Lockout](ctx, query, args...)
	row.UserID, row.Purpose = key.UserID, key.Purpose
	return row, err
}

func (DatabaseLockouts) Find(ctx context.Context, key LockoutSubject) (models.Lockout, error) {
	return readLockout(ctx, key, false)
}
func (DatabaseLockouts) Lock(ctx context.Context, key LockoutSubject, now int64) (models.Lockout, error) {
	if key.empty() {
		return models.Lockout{}, nil
	}
	if key.IdentifierDigest != nil {
		// Avoid both a speculative INSERT for a known counter and an InnoDB
		// gap lock on an absent identifier. Recheck under lock after a hit.
		if _, err := readLockout(ctx, key, false); err == nil {
			if row, err := readLockout(ctx, key, true); !errors.Is(err, sql.ErrNoRows) {
				return row, err
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return models.Lockout{}, err
		}
		query := "INSERT INTO lukk_identifier_locks(subject,attempts,last_failed) VALUES(?,0,?) ON CONFLICT(subject) DO NOTHING"
		d := db.From(ctx)
		if d.Dialect() == db.MySQL || d.Dialect() == db.MariaDB {
			query = "INSERT INTO lukk_identifier_locks(subject,attempts,last_failed) VALUES(?,0,?) ON DUPLICATE KEY UPDATE attempts=attempts"
		}
		if _, err := db.Exec(ctx, query, key.IdentifierDigest, now); err != nil {
			return models.Lockout{}, err
		}
	}
	row, err := readLockout(ctx, key, true)
	if key.IdentifierDigest == nil && errors.Is(err, sql.ErrNoRows) {
		return row, nil
	}
	return row, err
}

func (d DatabaseLockouts) RecordFailure(ctx context.Context, key LockoutSubject, row models.Lockout) error {
	if ok, err := key.published(ctx); !ok || err != nil {
		return err
	}
	return d.StoreAttempt(ctx, key, row)
}

func (DatabaseLockouts) StoreAttempt(ctx context.Context, key LockoutSubject, row models.Lockout) error {
	if key.empty() {
		return nil
	}
	if key.IdentifierDigest != nil {
		_, err := db.Exec(ctx, `UPDATE lukk_identifier_locks SET attempts=?,first_failed=?,last_failed=?,locked=?,guard_name=? WHERE subject=?`, row.Attempts, row.FirstFailed, row.LastFailed, row.Locked, key.Guard, key.IdentifierDigest)
		return err
	}
	result, err := db.Exec(ctx, "UPDATE lukk_lockouts SET attempts=?,first_failed=?,last_failed=?,locked=? WHERE user_id=? AND purpose=?", row.Attempts, row.FirstFailed, row.LastFailed, row.Locked, key.UserID, key.Purpose)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil || n > 0 {
		return err
	}
	query := "INSERT INTO lukk_lockouts(user_id,purpose,attempts,first_failed,last_failed,locked) VALUES(?,?,?,?,?,?)"
	if driver := db.From(ctx).Dialect(); driver == db.MySQL || driver == db.MariaDB {
		query += " ON DUPLICATE KEY UPDATE attempts=?,first_failed=?,last_failed=?,locked=?"
	} else {
		query += " ON CONFLICT(user_id,purpose) DO UPDATE SET attempts=?,first_failed=?,last_failed=?,locked=?"
	}
	_, err = db.Exec(ctx, query, key.UserID, key.Purpose, row.Attempts, row.FirstFailed, row.LastFailed, row.Locked, row.Attempts, row.FirstFailed, row.LastFailed, row.Locked)
	return err
}

func (d DatabaseLockouts) Release(ctx context.Context, key LockoutSubject) error {
	_, err := d.clear(ctx, key, false)
	return err
}

// Only the request that removes the observed lock may announce its
// release. A concurrent release or a newly locked counter wins the race.
func (d DatabaseLockouts) clear(ctx context.Context, key LockoutSubject, reserved bool) (models.Lockout, error) {
	// Cleanup may run without migrations. A reserved verification must
	// finish against its original store, even after a slow verifier.
	if !reserved {
		if ok, err := key.published(ctx); !ok || err != nil {
			return models.Lockout{}, err
		}
	}
	row, err := d.Find(ctx, key)
	if errors.Is(err, sql.ErrNoRows) {
		return models.Lockout{}, nil
	}
	if err != nil {
		return models.Lockout{}, err
	}
	return deleteCounter(ctx, key, row)
}

func deleteCounter(ctx context.Context, key LockoutSubject, row models.Lockout) (models.Lockout, error) {
	query := "DELETE FROM lukk_lockouts WHERE user_id=? AND purpose=?"
	args := []any{key.UserID, key.Purpose}
	if key.IdentifierDigest != nil {
		query = "DELETE FROM lukk_identifier_locks WHERE subject=?"
		args = []any{key.IdentifierDigest}
	}
	if row.Locked == nil {
		query += " AND locked IS NULL"
	} else {
		query += " AND locked=?"
		args = append(args, *row.Locked)
	}
	result, err := db.Exec(ctx, query, args...)
	if err != nil {
		return models.Lockout{}, err
	}
	n, err := result.RowsAffected()
	if err != nil || n == 0 {
		return models.Lockout{}, err
	}
	return row, nil
}

const userCounterQuery = `SELECT purpose,attempts,first_failed,last_failed,locked FROM lukk_lockouts`
const identifierCounterQuery = `SELECT 'login' AS purpose,attempts,first_failed,last_failed,locked FROM lukk_identifier_locks
 WHERE subject=? AND attempts>0`

// Match all purposes on exactly one guard, including older and custom
// counters. An underscore in a guard name must never be treated as a
// wildcard. Legacy unqualified purposes belong to the api guard.
func userCounterFilter(guard string, uid int64) (string, []any) {
	if guard == "" || guard == "api" {
		return " WHERE user_id=? AND purpose NOT LIKE '%:%'", []any{uid}
	}
	prefix := guard + ":"
	return " WHERE user_id=? AND substr(purpose,1,?)=?", []any{uid, len(prefix), prefix}
}

func (DatabaseLockouts) Summaries(ctx context.Context, guard string, uid int64, identifierDigest []byte) ([]models.Lockout, error) {
	var queries []string
	var args []any
	if ok, err := (LockoutSubject{UserID: uid}).published(ctx); err != nil {
		return nil, err
	} else if ok {
		where, values := userCounterFilter(guard, uid)
		queries = append(queries, userCounterQuery+where)
		args = values
	}
	if ok, err := (LockoutSubject{IdentifierDigest: identifierDigest}).published(ctx); err != nil {
		return nil, err
	} else if ok {
		queries = append(queries, identifierCounterQuery)
		args = append(args, identifierDigest)
	}
	if len(queries) == 0 {
		return nil, nil
	}
	return db.Select[models.Lockout](ctx, strings.Join(queries, " UNION ALL "), args...)
}

func (DatabaseLockouts) Forget(ctx context.Context, uid int64, identifierDigest []byte) error {
	if ok, err := (LockoutSubject{IdentifierDigest: identifierDigest}).published(ctx); err != nil {
		return err
	} else if ok {
		if _, err := db.Exec(ctx, "DELETE FROM lukk_identifier_locks WHERE subject=?", identifierDigest); err != nil {
			return err
		}
	}
	if ok, err := (LockoutSubject{UserID: uid}).published(ctx); !ok || err != nil {
		return err
	}
	return forgetUserCounters(ctx, uid)
}

func forgetUserCounters(ctx context.Context, uid int64) error {
	where, args := userCounterFilter(ErasureGuard(ctx), uid)
	_, err := db.Exec(ctx, "DELETE FROM lukk_lockouts"+where, args...)
	return err
}

func (DatabaseLockouts) Prune(ctx context.Context, before int64) error {
	_, err := pruneLocks(ctx, before, nil)
	return err
}
