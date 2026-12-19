//go:build integration

package lukk

import (
	"context"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"go.laravel.com/db"
)

func TestReserveBeforeAuthenticator(t *testing.T) {
	var calls, events atomic.Int32
	f := setup(t, func(c *Config) {
		c.LoginTimebox = time.Millisecond
		c.LockoutAttempts = 3
		c.RateMultiplier = 10
		c.Hooks.AuthenticateUsing = func(ctx context.Context, _, _ string) (int64, error) {
			if db.InTransaction(ctx) {
				t.Error("authenticator called with a database lock")
			}
			calls.Add(1)
			return 0, nil
		}
		c.Hooks.OnEvent = func(_ context.Context, e Event) {
			if e.Kind == AccountLocked && e.Subject == "id:1" {
				events.Add(1)
			}
		}
	})
	f.register(t)
	results := parallelResponses(8, func(_ int) *httptest.ResponseRecorder { return f.send("POST", "/auth/login", creds(), "", "") })
	statuses := map[int]int{}
	for _, res := range results {
		statuses[res.Code]++
	}
	if calls.Load() != 3 || events.Load() != 1 || statuses[422] != 3 || statuses[423] != 5 {
		t.Fatalf("calls=%d events=%d responses=%v", calls.Load(), events.Load(), statuses)
	}
}

func TestLastReservedAttemptCanSucceed(t *testing.T) {
	var locks int
	f := setup(t, func(c *Config) {
		c.LoginTimebox = time.Millisecond
		c.LockoutAttempts = 2
		c.Hooks.OnEvent = func(_ context.Context, e Event) {
			if e.Kind == AccountLocked || e.Kind == AccountReleased {
				locks++
			}
		}
	})
	f.register(t)
	bad := creds()
	bad["password"] = "wrong"
	for range 2 {
		f.call(t, 422, "POST", "/auth/login", bad, "", "")
		f.call(t, 200, "POST", "/auth/login", creds(), "", "")
	}
	if locks != 0 {
		t.Fatal("successful credentials caused a lock notification")
	}
}

func TestCustomAuthenticatorRespectsTargetLock(t *testing.T) {
	f := setup(t, func(c *Config) {
		c.LoginTimebox = time.Millisecond
		c.LockoutAttempts = 1
		c.Hooks.AuthenticateUsing = func(_ context.Context, id, _ string) (int64, error) {
			if id == "alias@example.com" {
				return 1, nil
			}
			return 0, nil
		}
	})
	f.register(t)
	f.call(t, 422, "POST", "/auth/login", creds(), "", "")
	alias := creds()
	alias["email"] = "alias@example.com"
	f.call(t, 423, "POST", "/auth/login", alias, "", "")
	if err := f.Release(t.Context(), "user@example.com", "login"); err != nil {
		t.Fatal(err)
	}
	f.call(t, 200, "POST", "/auth/login", alias, "", "")
}
