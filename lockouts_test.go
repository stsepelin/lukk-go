//go:build integration

package lukk

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/stsepelin/lukk-go/models"
)

// An implementation of the original contract, without StoreAttempt.
// Simulate a lock committed by a concurrent request after preflight.
type lockAfterPreflight struct{ LockoutRepository }

func (lockAfterPreflight) Find(context.Context, LockoutSubject) (models.Lockout, error) {
	return models.Lockout{}, sql.ErrNoRows
}

func TestFailureOnlyLockouts(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store := DatabaseLockouts{}
	f := setup(t, func(c *Config) {
		c.LockoutAttempts = 2
		c.ReleaseAfter = 30
		c.Lockouts = lockAfterPreflight{store}
		c.LoginTimebox = time.Millisecond
	})
	f.register(t)
	attempt := func(password string, status int) {
		t.Helper()
		result, err := f.Attempt(ctx, "client", "user@example.com", password)
		if status == 200 {
			if result.Pair == nil || err != nil {
				t.Fatal("valid login refused", err)
			}
			return
		}
		requireRefusal(t, err, status, "email")
	}
	key := LockoutSubject{Guard: f.GuardName(), Purpose: "login", UserID: 1}
	identifier := (&request{Server: f.Server}).identifierSubject("user@example.com")
	attempt("incorrect", 422)
	attempt("incorrect", 422)
	attempt("password", 423)
	// Even after the identifier lock is cleared the user lock still wins.
	if err := store.Release(f.db.Context(ctx), identifier); err != nil {
		t.Fatal(err)
	}
	attempt("password", 423)
	f.nowAt = f.nowAt.Add(31 * time.Second)
	attempt("incorrect", 422)
	row, err := store.Find(f.db.Context(ctx), key)
	if err != nil || row.Attempts != 1 || row.Locked != nil || row.FirstFailed == nil || *row.FirstFailed != f.nowAt.Unix() {
		t.Fatal("expired lock did not restart the failure window", err)
	}
	attempt("password", 200)
	for _, k := range []LockoutSubject{key, identifier} {
		if _, err := store.Find(f.db.Context(ctx), k); !errors.Is(err, sql.ErrNoRows) {
			t.Fatal("successful login did not clear failures", err)
		}
	}
}

func TestLockoutStoreFailures(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, query, action string }{
		{"login identifier lock", "from lukk_identifier_locks", "login"},
		{"login user lock", "from lukk_lockouts", "login"},
		{"login user release", "delete from lukk_lockouts", "login"},
		{"operator identifier lock", "from lukk_identifier_locks", "release"},
		{"operator identifier release", "delete from lukk_identifier_locks", "release"},
		{"operator user release", "delete from lukk_lockouts", "release"},
		{"erase identifier lock", "delete from lukk_identifier_locks", "forget"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			f := newSessionStoreFixture(t, func(c *Config) {
				c.LockoutAttempts = 3
				c.Lockouts = lockAfterPreflight{DatabaseLockouts{}}
			})
			f.register(t)
			const email = "user@example.com"
			_, err := f.Attempt(ctx, "client", email, "incorrect")
			requireRefusal(t, err, 422, "email")
			key := (&request{Server: f.Server}).identifierSubject(email)
			f.query = tc.query
			switch tc.action {
			case "login":
				_, err = f.Attempt(ctx, "client", email, "password")
			case "release":
				err = f.Release(ctx, email, "login")
			case "forget":
				err = f.cfg.Lockouts.Forget(f.db.Context(ctx), 1, key.IdentifierDigest)
			}
			if !errors.Is(err, errSessionStore) {
				t.Fatal("counter failure was swallowed", err)
			}
			for _, k := range []LockoutSubject{key, {Guard: f.GuardName(), Purpose: "login", UserID: 1}} {
				row, err := (DatabaseLockouts{}).Find(f.db.Context(ctx), k)
				if err != nil || row.Attempts != 1 {
					t.Fatal("partially released lockout", err)
				}
			}
		})
	}
}

// PHP DatabaseLockoutRepositoryTest covers an application clock lagging
// behind the database that stamped the lock.
func TestLockoutClockSkew(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { c.LockoutAttempts = 1; c.ReleaseAfter = 30; c.NoLoginTimebox = true })
	f.register(t)
	_, err := f.Attempt(t.Context(), "caller", "user@example.com", "incorrect")
	requireRefusal(t, err, 422, "email")
	f.nowAt = f.nowAt.Add(-10 * time.Second)
	_, err = f.Attempt(t.Context(), "caller", "user@example.com", "password")
	locked := requireRefusal(t, err, 423, "email")
	if locked.RetryAfter != 20*time.Second || locked.Fields["email"] != "Too many login attempts. Please try again in 20 seconds." {
		t.Fatalf("clock skew changed the retry delay to %s", locked.RetryAfter)
	}
}
