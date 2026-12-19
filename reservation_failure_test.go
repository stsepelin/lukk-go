//go:build integration

package lukk

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestReservationRollsBackPendingIdentifierLock(t *testing.T) {
	t.Parallel()
	var locked []Event
	f := newSessionStoreFixture(t, func(c *Config) {
		c.LockoutAttempts = 2
		c.Hooks.OnEvent = func(_ context.Context, e Event) {
			if e.Kind == AccountLocked {
				locked = append(locked, e)
			}
		}
	})
	f.register(t)
	ctx := t.Context()
	const email = "user@example.com"
	_, err := f.Attempt(ctx, "caller", email, "wrong")
	requireRefusal(t, err, 422, "email")

	// Another request has reserved the last identifier slot and has not
	// reported its verdict. Only the next reservation would lock it.
	store := DatabaseLockouts{}
	dbctx := f.db.Context(ctx)
	id := (&request{Server: f.Server}).identifierSubject(email)
	account := LockoutSubject{UserID: 1, Purpose: "login", Guard: f.GuardName()}
	row, err := store.Find(dbctx, id)
	if err != nil {
		t.Fatal(err)
	}
	row.Attempts++
	if err := store.StoreAttempt(dbctx, id, row); err != nil {
		t.Fatal(err)
	}

	f.query = "update lukk_lockouts"
	result, err := f.Attempt(ctx, "caller", email, "wrong")
	if !errors.Is(err, errSessionStore) || result.Pair != nil || len(locked) != 0 {
		t.Fatal("account write failure issued tokens or announced a lock", err)
	}
	checkCounter := func(key LockoutSubject, attempts int, held bool) {
		t.Helper()
		got, err := store.Find(dbctx, key)
		if err != nil || got.Attempts != attempts || (got.Locked != nil) != held {
			t.Fatalf("counter for user %d: got %+v, %v, want %d attempts, locked=%t", key.UserID, got, err, attempts, held)
		}
	}
	checkCounter(id, 2, false)
	checkCounter(account, 1, false)
	_, err = f.Attempt(ctx, "caller", email, "wrong")
	requireRefusal(t, err, 423, "email")
	checkCounter(id, 3, true)
	checkCounter(account, 2, false)
	if len(locked) != 1 || locked[0].Subject != "idn:sha256:"+emailHash(email) {
		t.Fatal("retry must announce only the identifier lock")
	}
}

func TestReservationFailuresNeverIssueSessions(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, query       string
		skip              int
		correct, reserved bool
	}{
		{"lookup", "from lukk_users", 0, true, false},
		{"identifier lock", "insert into lukk_identifier_locks", 0, true, false},
		{"account reservation", "insert into lukk_lockouts", 0, true, false},
		{"verdict release", "delete from lukk_lockouts", 0, true, true},
		{"verdict lock", "from lukk_identifier_locks", 3, false, true},
		{"verdict update", "update lukk_identifier_locks", 1, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var locked int
			f := newSessionStoreFixture(t, func(c *Config) {
				c.LockoutAttempts = 1
				c.Hooks.OnEvent = func(_ context.Context, e Event) {
					if e.Kind == AccountLocked {
						locked++
					}
				}
			})
			f.register(t)
			f.query, f.skip = tc.query, tc.skip
			password := "incorrect"
			if tc.correct {
				password = "password"
			}
			ctx := t.Context()
			result, err := f.Attempt(ctx, "caller", "user@example.com", password)
			if !errors.Is(err, errSessionStore) || result.Pair != nil || locked != 0 {
				t.Fatal("failed reservation granted access or published a lock", err)
			}
			// A failed verdict must leave both committed reservations in
			// place. A failure during reservation must leave neither.
			for _, key := range []LockoutSubject{
				(&request{Server: f.Server}).identifierSubject("user@example.com"),
				{UserID: 1, Purpose: "login", Guard: f.GuardName()},
			} {
				row, err := f.cfg.Lockouts.Find(f.db.Context(ctx), key)
				if tc.reserved {
					if err != nil || row.Attempts != 1 || row.Locked != nil {
						t.Fatal("lost reservation after failed verdict", err)
					}
				} else if !errors.Is(err, sql.ErrNoRows) {
					t.Fatal("partial reservation committed", err)
				}
			}
			if families, err := f.SessionsForSubject(ctx, "1"); err != nil || len(families) != 1 {
				t.Fatal("unexpected session after failed attempt", err)
			}
		})
	}
}

func TestReservedAliasMustNotClearOriginalUsersCounter(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t, func(c *Config) {
		c.LockoutAttempts = 3
		c.Hooks.AuthenticateUsing = func(context.Context, string, string) (int64, error) { return 2, nil }
	})
	f.register(t)
	other := creds()
	other["email"] = "other@example.com"
	f.call(t, 200, "POST", "/auth/register", other, "", "")
	result, err := f.Attempt(ctx, "caller", "user@example.com", "sso")
	if err != nil || result.Pair == nil || f.verify(result.Pair.AccessToken).Subject != "2" {
		t.Fatal("wrong authenticated subject", err)
	}
	key := LockoutSubject{UserID: 1, Purpose: "login", Guard: f.GuardName()}
	if row, err := f.cfg.Lockouts.Find(f.db.Context(ctx), key); err != nil || row.Attempts != 1 {
		t.Fatal("authentication for a different account released the reserved counter", err)
	}
}

// A process may disappear after committing the last reservation and
// before reporting a verdict. The next request must start the release
// timer without calling the authenticator again.
func TestAbandonedLoginReservation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	var calls, locked int
	f := setup(t, func(c *Config) {
		c.LockoutAttempts = 1
		c.ReleaseAfter = 30
		c.NoLoginTimebox = true
		c.Hooks.AuthenticateUsing = func(context.Context, string, string) (int64, error) {
			calls++
			if calls == 1 {
				return 0, errSessionStore
			}
			return 1, nil
		}
		c.Hooks.OnEvent = func(_ context.Context, e Event) {
			if e.Kind == AccountLocked {
				locked++
			}
		}
	})
	f.register(t)
	const email = "user@example.com"
	if _, err := f.Attempt(ctx, "caller", email, "password"); !errors.Is(err, errSessionStore) {
		t.Fatal(err)
	}
	for range 2 {
		_, err := f.Attempt(ctx, "caller", email, "password")
		requireRefusal(t, err, 423, "email")
	}
	if calls != 1 || locked != 2 {
		t.Fatalf("expected one check and one event per counter, got %d checks and %d events", calls, locked)
	}
	f.nowAt = f.nowAt.Add(31 * time.Second)
	if login, err := f.Attempt(ctx, "caller", email, "password"); err != nil || login.Pair == nil || calls != 2 {
		t.Fatal("abandoned reservation never released", err)
	}
}
