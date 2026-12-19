package lukk

import (
	"strings"
	"time"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/db"
)

// Account export and erasure can run without the optional lockout tables.
// Check their shape inside the account transaction. A failed schema query
// is a storage error, and authentication still requires its configured store.
type accountCounters struct {
	native, legacy, identifiers bool
}

func (q *request) counterTables() (accountCounters, error) {
	var tables accountCounters
	switch q.cfg.Lockouts.(type) {
	case DatabaseLockouts, *DatabaseLockouts:
		// Only the built-in store uses the package schema.
	default:
		return accountCounters{native: true, identifiers: true}, nil
	}
	ctx := q.tx.ctx
	schema := db.From(ctx).Schema()
	published, err := schema.HasTable(ctx, "lukk_lockouts")
	if err != nil {
		return tables, err
	}
	if published {
		tables.legacy, err = schema.HasColumn(ctx, "lukk_lockouts", "subject")
		if err != nil {
			return tables, err
		}
		tables.native = !tables.legacy
	}
	tables.identifiers, err = schema.HasTable(ctx, "lukk_identifier_locks")
	return tables, err
}

// A PHP-format counter names a public subject or a normalized identifier.
// Never match a missing identifier or use the Go surrogate account ID here.
func (q *request) legacyCounterFilter() (string, []any) {
	where := " WHERE guard=? AND subject IN (?,?"
	// A PHP table may use MySQL's case-insensitive default collation.
	// Guard names and public subjects are exact keys in Go.
	if q.tx.mysql() {
		where = " WHERE CAST(guard AS BINARY)=? AND CAST(subject AS BINARY) IN (?,?"
	}
	args := []any{q.cfg.Guard, "id:" + q.a.subject, q.a.subject}
	if id := foldIdentifier(q.a.loginIdentifier); id != "" {
		where += ",?,?"
		args = append(args, "idn:"+id, "idn:sha256:"+emailHash(id))
	}
	return where + ")", args
}

func (q *request) lockouts() ([]object, error) {
	tables, err := q.counterTables()
	if err != nil {
		return nil, err
	}
	ctx := q.tx.ctx
	key := q.identifierSubject(q.a.loginIdentifier).IdentifierDigest
	var rows []models.Lockout
	switch {
	case tables.native && tables.identifiers:
		rows, err = q.cfg.Lockouts.Summaries(ctx, q.cfg.Guard, q.a.id, key)
	case tables.native:
		where, args := userCounterFilter(q.cfg.Guard, q.a.id)
		rows, err = db.Select[models.Lockout](ctx, userCounterQuery+where, args...)
	case tables.identifiers:
		rows, err = db.Select[models.Lockout](ctx, identifierCounterQuery, key)
	}
	if err != nil {
		return nil, err
	}
	items := make([]object, 0, len(rows))
	for _, r := range rows {
		items = append(items, counterSummary(strings.TrimPrefix(r.Purpose, q.cfg.Guard+":"), r.Attempts, r.FirstFailed, &r.LastFailed, r.Locked))
	}
	if tables.legacy {
		where, args := q.legacyCounterFilter()
		type legacyCounter struct {
			Purpose                        string
			Attempts                       int
			CreatedAt, UpdatedAt, LockedAt *time.Time
		}
		old, err := db.Select[legacyCounter](ctx, "SELECT purpose,attempts,created_at,updated_at,locked_at FROM lukk_lockouts"+where+" ORDER BY purpose,created_at", args...)
		if err != nil {
			return nil, err
		}
		for _, r := range old {
			items = append(items, counterSummary(r.Purpose, r.Attempts, counterTime(r.CreatedAt), counterTime(r.UpdatedAt), counterTime(r.LockedAt)))
		}
	}
	return items, nil
}

func counterTime(t *time.Time) *int64 {
	if t == nil {
		return nil
	}
	return new(t.Unix())
}

func counterSummary(purpose string, attempts int, first, last, locked *int64) object {
	return object{"purpose": purpose, "attempts": attempts, "first_failed_at": iso(first), "last_failed_at": iso(last), "locked_at": iso(locked)}
}

func (q *request) forgetCounters() error {
	ctx := q.tx.ctx
	tables, err := q.counterTables()
	if err != nil {
		return err
	}
	key := q.identifierSubject(q.a.loginIdentifier).IdentifierDigest
	if tables.native && tables.identifiers {
		return q.cfg.Lockouts.Forget(ctx, q.a.id, key)
	}
	if tables.identifiers {
		if _, err = db.Exec(ctx, "DELETE FROM lukk_identifier_locks WHERE subject=?", key); err != nil {
			return err
		}
	}
	if tables.native {
		err = forgetUserCounters(ctx, q.a.id)
	}
	if tables.legacy {
		where, args := q.legacyCounterFilter()
		_, err = db.Exec(ctx, "DELETE FROM lukk_lockouts"+where, args...)
	}
	return err
}
