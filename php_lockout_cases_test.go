//go:build integration && conformance

package lukk

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"go.laravel.com/db"
)

type phpCounter struct {
	Subject  string `json:"subject"`
	Guard    string `json:"guard"`
	Attempts int    `json:"attempts"`
	First    *int64 `json:"first"`
	Last     *int64 `json:"last"`
	Locked   *int64 `json:"locked"`
}

type lockoutInput struct {
	Args             []json.RawMessage
	TrackEvents      bool
	Limit            int
	After, Now       int64
	Rows, Interleave []phpCounter
}

// Seed the exact state before a PHP method, including the test clock. The
// empty PHP guard denotes the primary guard. A nil row list means the
// optional storage was never published, distinct from an empty table.
func replayLockoutCase(t *testing.T, op string, raw json.RawMessage) any {
	t.Helper()
	input := probeRead[lockoutInput](t, raw)
	var released int
	f := setup(t, func(c *Config) {
		c.LockoutAttempts, c.ReleaseAfter = input.Limit, input.After
		c.Hooks.OnEvent = func(_ context.Context, e Event) {
			if e.Kind == AccountReleased {
				released++
			}
		}
	})
	f.nowAt = time.UnixMicro(input.Now).UTC()
	ctx := f.db.Context(t.Context())
	q := request{Server: f.Server}
	store := q.cfg.Lockouts
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(op, err)
		}
	}
	exec := func(ctx context.Context, query string, args ...any) {
		t.Helper()
		_, err := db.Exec(ctx, query, args...)
		must(err)
	}
	keyFor := func(guard, subject string) LockoutSubject {
		scoped := *f.Server
		scoped.cfg.Guard = cmp.Or(guard, "api")
		return (&request{Server: &scoped}).identifierSubject(subject)
	}
	// Preserve a manually inserted blank-subject row, which no valid
	// operation may ever address. Lookup and seeding have different rules.
	seed := func(ctx context.Context, rows []phpCounter) {
		for _, r := range rows {
			k := keyFor(r.Guard, r.Subject)
			exec(ctx, "INSERT INTO lukk_identifier_locks(subject,guard_name,attempts,first_failed,last_failed,locked) VALUES(?,?,?,?,?,?)", k.IdentifierDigest, k.Guard, r.Attempts, r.First, r.Last, r.Locked)
		}
	}
	if input.Rows == nil {
		exec(ctx, "DROP TABLE lukk_identifier_locks")
	} else if len(input.Rows) == 1 && input.Rows[0].Last == nil {
		// Timestamp-less legacy records use the export path for the PHP schema.
		f.register(t)
		exec(ctx, "ALTER TABLE lukk_lockouts RENAME TO unpublished")
		exec(ctx, "CREATE TABLE lukk_lockouts(purpose TEXT,subject TEXT,guard TEXT,attempts TEXT,created_at TIMESTAMP,updated_at TIMESTAMP,locked_at TIMESTAMP)")
		exec(ctx, "INSERT INTO lukk_lockouts(purpose,subject,guard,attempts) VALUES('login','id:1','api',?)", input.Rows[0].Attempts)
		data, err := f.ExportAccount(ctx, "1")
		must(err)
		return object{"result": data["lockouts"], "released": nil}
	} else {
		seed(ctx, input.Rows)
	}

	var guard, subject string
	var names []string
	switch op {
	case "lockout.prune":
	case "lockout.forget", "lockout.summariesForSubjects":
		names = probeRead[[]string](t, input.Args[0])
		guard = probeRead[string](t, input.Args[1])
	default:
		if probeRead[string](t, input.Args[0]) != "login" {
			t.Fatal("unexpected counter purpose")
		}
		subject = probeRead[string](t, input.Args[1])
		guard = probeRead[string](t, input.Args[2])
	}
	f.cfg.Guard = cmp.Or(guard, "api")
	lookup := func(name string) LockoutSubject {
		if name == "" {
			return LockoutSubject{}
		}
		return q.identifierSubject(name)
	}
	key := lookup(subject)
	candidates := slices.Clone(input.Rows)
	if subject != "" && !slices.ContainsFunc(candidates, func(c phpCounter) bool { return c.Subject == subject && c.Guard == guard }) {
		candidates = append(candidates, phpCounter{Subject: subject, Guard: guard})
	}
	count := func() int {
		if input.Rows == nil {
			return 0
		}
		n, err := db.Table("lukk_identifier_locks").Count(ctx)
		must(err)
		return n
	}
	var result any
	mutate := true
	switch op {
	case "lockout.recordFailure":
		result = 0
		ok, err := key.published(ctx)
		must(err)
		if ok {
			must(q.withTransaction(ctx, func() error {
				row, err := store.Lock(q.tx.ctx, key, q.now)
				if err != nil {
					return err
				}
				return q.recordFailure(key, row, Event{Kind: AccountLocked, Purpose: "login", Subject: subject})
			}))
			row, err := store.Find(ctx, key)
			must(err)
			result = row.Attempts
		}
	case "lockout.locked", "lockout.availableIn":
		mutate = false
		row, err := store.Find(ctx, key)
		if !errors.Is(err, sql.ErrNoRows) {
			must(err)
		}
		if op == "lockout.locked" {
			result = q.held(row.Locked)
		} else if seconds, ok := lockoutAvailableIn(row.Locked, f.nowAt, input.After); ok {
			result = seconds
		}
	case "lockout.release":
		result = 0
		if input.Interleave == nil {
			verdict, err := f.releaseLockout(ctx, subject, "login")
			must(err)
			if verdict.cleared {
				result = 1
			}
		} else {
			// Place the original competing write between read and conditional delete.
			row, err := store.Find(ctx, key)
			must(err)
			exec(ctx, "DELETE FROM lukk_identifier_locks")
			seed(ctx, input.Interleave)
			removed, err := deleteCounter(ctx, key, row)
			must(err)
			if removed.Attempts != 0 {
				result = 1
			}
		}
	case "lockout.forget":
		before := count()
		for _, name := range names {
			must(store.Forget(ctx, 0, lookup(name).IdentifierDigest))
		}
		result = before - count()
	case "lockout.summariesForSubjects":
		mutate = false
		summaries := []object{}
		for _, name := range names {
			rows, err := store.Summaries(ctx, f.cfg.Guard, 0, lookup(name).IdentifierDigest)
			must(err)
			for _, r := range rows {
				summaries = append(summaries, object{"purpose": r.Purpose, "attempts": r.Attempts, "first_failed_at": r.FirstFailed, "last_failed_at": r.LastFailed, "locked_at": r.Locked})
			}
		}
		result = summaries
	case "lockout.prune":
		report, err := f.PruneWithReport(ctx, probeRead[int](t, input.Args[0]))
		must(err)
		result = report.Lockouts
	default:
		t.Fatalf("unknown lockout operation %s", op)
	}
	out := object{"result": result, "released": nil}
	if input.TrackEvents {
		out["released"] = released
	}
	if mutate {
		var actual []phpCounter
		if input.Rows != nil {
			actual = []phpCounter{}
		}
		for _, c := range candidates {
			row, err := store.Find(ctx, keyFor(c.Guard, c.Subject))
			if errors.Is(err, sql.ErrNoRows) || input.Rows == nil {
				continue
			}
			must(err)
			actual = append(actual, phpCounter{c.Subject, c.Guard, row.Attempts, row.FirstFailed, &row.LastFailed, row.Locked})
		}
		if len(actual) != count() {
			t.Fatal("unaccounted counter after", op)
		}
		slices.SortFunc(actual, func(a, b phpCounter) int {
			return cmp.Or(cmp.Compare(a.Guard, b.Guard), cmp.Compare(a.Subject, b.Subject))
		})
		out["rows"] = actual
	}
	return out
}
