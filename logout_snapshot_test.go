//go:build integration

package lukk

import (
	"context"
	"database/sql/driver"
	"errors"
	"testing"
	"time"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/db"
	"go.laravel.com/db/mysql"
)

// Commit a write between the logout lookup and its locking read. MariaDB
// with snapshot isolation must restart, other engines can lock the new row.
type changedLogoutFamily struct {
	RefreshTokenRepository
	pool    *db.DB
	reads   int
	lockErr error
}

func (s *changedLogoutFamily) FindByHash(ctx context.Context, guard string, hash []byte) (models.Family, models.RefreshToken, error) {
	f, token, err := s.RefreshTokenRepository.FindByHash(ctx, guard, hash)
	s.reads++
	if err == nil && s.reads == 1 {
		_, err = s.pool.Exec(db.Outside(ctx), "UPDATE lukk_families SET rotated=created+1 WHERE id=?", f.ID)
	}
	return f, token, err
}

func (s *changedLogoutFamily) FindFamilyForUpdate(ctx context.Context, guard, id string) (models.Family, error) {
	f, err := s.RefreshTokenRepository.FindFamilyForUpdate(ctx, guard, id)
	if err != nil {
		s.lockErr = err
	}
	return f, err
}

func checkLogoutSnapshot(t *testing.T, f *fixture) {
	t.Helper()
	ctx := t.Context()
	pair := newPair(t, f)
	repo := &changedLogoutFamily{RefreshTokenRepository: f.cfg.RefreshTokens, pool: f.db}
	f.cfg.RefreshTokens = repo
	defer func() { f.cfg.RefreshTokens = repo.RefreshTokenRepository }()
	if err := f.EndSession(ctx, "", []string{pair.RefreshToken}, "snapshot-logout"); err != nil {
		t.Fatal(err)
	}
	if p, err := f.Verify(ctx, pair.AccessToken); err != nil || p != nil {
		t.Fatal("logout missed changed family", err)
	}
	var snapshots bool
	if f.db.Dialect() == db.MariaDB {
		if err := f.row(ctx, "SELECT @@innodb_snapshot_isolation AND @@tx_isolation='REPEATABLE-READ'").Scan(&snapshots); err != nil {
			t.Fatal(err)
		}
	}
	if !snapshots {
		if repo.reads != 1 || repo.lockErr != nil {
			t.Fatal("unexpected restart", repo.reads, repo.lockErr)
		}
		return
	}
	if repo.reads != 2 || mysql.Driver.Code(repo.lockErr) != "1020" {
		t.Fatalf("expected one snapshot restart, got %d reads and %v", repo.reads, repo.lockErr)
	}

	// Use a real driver error to exercise the retry boundaries without
	// importing an additional driver or relying on error message matching.
	for _, tc := range []struct {
		name string
		want int
	}{{"limit", 3}, {"nested", 1}, {"canceled", 1}, {"unmarked", 1}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			switch tc.name {
			case "nested":
				tx, err := f.db.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback(ctx)
				ctx = tx.Context(ctx)
			case "canceled":
				canceled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = canceled
			}
			attempts := 0
			_, err := retrySnapshot(ctx, f.db, func() (bool, error) {
				attempts++
				if tc.name == "unmarked" {
					return false, repo.lockErr
				}
				return false, snapshotRead{repo.lockErr}
			})
			if attempts != tc.want || err != repo.lockErr {
				t.Fatal("unexpected attempts or changed error", attempts, err)
			}
		})
	}
	writer := &failedPublication{RevocationStore: f.cfg.Denylist, err: repo.lockErr}
	f.cfg.Denylist = writer
	defer func() { f.cfg.Denylist = writer.RevocationStore }()
	for _, family := range []any{nil, "snapshot-family"} {
		writer.calls = 0
		access := coIssued(t, f.Server, "1", "snapshot-token", family)
		if err := f.EndSession(ctx, access, nil, "caller"); !errors.Is(err, repo.lockErr) || writer.calls != 1 {
			t.Fatal("repeated a publication", writer.calls, err)
		}
	}
}

type failedPublication struct {
	RevocationStore
	calls int
	err   error
}

func (d *failedPublication) RevokeToken(context.Context, string, time.Time) error {
	d.calls++
	return d.err
}
func (d *failedPublication) RevokeFamily(context.Context, string, time.Time) error {
	d.calls++
	return d.err
}

// Both refresh lookups must succeed before publishing either revocation.
func TestSecondLogoutLookupFailure(t *testing.T) {
	t.Parallel()
	d := newSessionDenylist()
	f := newSessionStoreFixture(t, func(c *Config) { c.Denylist = d })
	_, first := f.register(t)
	second := newPair(t, f.fixture).RefreshToken
	f.query, f.skip = "from lukk_families where id=? and guard_name=? and user_id is not null", 1
	if err := f.EndSession(t.Context(), "", []string{first, second}, "caller"); !errors.Is(err, errSessionStore) || len(d.families) != 0 {
		t.Fatal("unexpected revocation outcome", len(d.families), err)
	}
	f.assertUnspent(t, first)
	f.assertUnspent(t, second)
}

// A failed rollback is a separate error. Never retry a transaction
// whose outcome is uncertain, and preserve both causes for callers.
func TestSnapshotRollbackFailure(t *testing.T) {
	t.Parallel()
	rollback := errors.New("rollback failed")
	d := failureDatabase(t, func(query string, _ []driver.NamedValue) error {
		if query == "ROLLBACK" {
			return rollback
		}
		return nil
	})
	s, err := NewWithDatabase(d, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	q := request{Server: s}
	attempts := 0
	_, err = retrySnapshot(t.Context(), d, func() (bool, error) {
		attempts++
		return false, q.withTransaction(t.Context(), func() error {
			return snapshotRead{errSessionStore}
		})
	})
	if attempts != 1 || !errors.Is(err, errSessionStore) || !errors.Is(err, rollback) {
		t.Fatal(attempts, err)
	}
}
