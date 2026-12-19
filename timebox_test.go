//go:build integration

package lukk

import (
	"context"
	"database/sql/driver"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// Include time spent reserving the rate limit in the minimum response
// time. A fixed delay after the work would leak the cost of the lookup.
func TestAuthenticationTimeboxes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := failureDatabase(t, func(query string, _ []driver.NamedValue) error {
			if strings.HasPrefix(query, "INSERT INTO lukk_limits") {
				time.Sleep(10 * time.Millisecond)
			}
			return nil
		})
		defer d.Close()
		c := testConfig()
		c.LoginTimebox = 50 * time.Millisecond
		c.ResetTimebox = 100 * time.Millisecond
		c.PasswordReset = true
		c.ResetURL = "https://example.test/reset"
		c.Notify = func(context.Context, string, string, string) error { return nil }
		s, err := NewWithDatabase(d, c)
		if err != nil {
			t.Fatal(err)
		}
		ctx := t.Context()
		start := time.Now()
		_, err = s.Attempt(ctx, "client", "bad", "")
		if elapsed := time.Since(start); err == nil || elapsed != c.LoginTimebox {
			t.Fatalf("invalid login took %v: %v", elapsed, err)
		}
		start = time.Now()
		err = s.SendResetLink(ctx, "client", "unknown@example.com")
		if elapsed := time.Since(start); err != nil || elapsed != c.ResetTimebox {
			t.Fatalf("unknown email took %v: %v", elapsed, err)
		}
		start = time.Now()
		err = s.ResetPassword(ctx, "client", PasswordReset{})
		if elapsed := time.Since(start); err == nil || elapsed != c.ResetTimebox {
			t.Fatalf("invalid reset took %v: %v", elapsed, err)
		}
	})
}
