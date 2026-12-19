//go:build integration

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stsepelin/lukk-go"
)

func standaloneCLI(t *testing.T, args ...string) string {
	t.Helper()
	for _, pair := range os.Environ() {
		key, _, _ := strings.Cut(pair, "=")
		if strings.HasPrefix(key, "LUKK_") {
			t.Setenv(key, "")
		}
	}
	old := os.Args
	os.Args = append([]string{"lukk"}, args...)
	t.Cleanup(func() { os.Args = old })
	path := filepath.Join(t.TempDir(), "standalone.sqlite")
	t.Setenv("LUKK_DB", path)
	t.Setenv("LUKK_DATABASE_URL", "")
	t.Setenv("LUKK_SECRET", strings.Repeat("x", 32))
	t.Setenv("LUKK_ALGORITHM", "HS256")
	// Never bind to a production port if a malformed setting goes unnoticed.
	t.Setenv("LUKK_PORT", "invalid")
	return path
}

func TestMaintenance(t *testing.T) {
	standaloneCLI(t, "lukk:prune")
	// Offline commands do not need access to the listener's private key.
	t.Setenv("LUKK_TLS_MODE", "require-hybrid")
	if err := run(); err != nil {
		t.Fatal(err)
	}
	os.Args = []string{"lukk", "lukk:release", "user@example.com", "--purpose=login"}
	if err := run(); err == nil || !strings.Contains(err.Error(), "No login lock found") {
		t.Fatal("expected missing login lock", err)
	}
	t.Setenv("LUKK_DATABASE_URL", "sqlite::memory:")
	d, err := database()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err = lukk.MigrateDatabase(t.Context(), d); err != nil {
		t.Fatal(err)
	}
}

func TestTLSStartupRefusesBeforeMigration(t *testing.T) {
	path := standaloneCLI(t)
	t.Setenv("LUKK_TLS_MODE", "require-hybrid")
	if err := run(); err == nil || !strings.Contains(err.Error(), "LUKK_TLS_CERT_FILE") {
		t.Fatal("expected a missing certificate error", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("invalid TLS settings opened the database", err)
	}
}

func TestMainCommand(t *testing.T) {
	path := standaloneCLI(t, "lukk:prune")
	main()
	info, err := os.Stat(path)
	if err != nil || info.Size() == 0 || info.Mode().Perm()&0077 != 0 {
		t.Fatal("CLI did not create a private database", err)
	}
}

func TestUnknownCommand(t *testing.T) {
	path := standaloneCLI(t, "lukk:missing")
	var failure string
	runCLI(func(args ...any) { failure = fmt.Sprint(args...) })
	if !strings.Contains(failure, "unknown command") {
		t.Fatal("failure not reported", failure)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unknown command opened the database", err)
	}
}

func TestStartupRefusals(t *testing.T) {
	for _, tc := range []struct{ name, key, value, reason string }{
		{"environment", "LUKK_ALGORITHM", "unknown", "LUKK_ALGORITHM"},
		{"database", "LUKK_DB", t.TempDir(), "is a directory"},
		{"signing policy", "LUKK_SECRET", "short", "HMAC"},
		{"route registration", "LUKK_DOMAIN", "https://example.test", "routing:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			standaloneCLI(t)
			t.Setenv(tc.key, tc.value)
			if err := run(); err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatal("wrong startup error", err)
			}
		})
	}
	for _, tc := range []struct {
		name, sql, reason string
		migrated          bool
	}{
		{"migration", "CREATE TABLE migrations (wrong INTEGER)", "column", false},
		{"initial prune", "ALTER TABLE lukk_limits RENAME COLUMN expires TO incompatible", "expires", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			standaloneCLI(t)
			d, err := database()
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			if tc.migrated {
				if err = lukk.MigrateDatabase(t.Context(), d); err != nil {
					t.Fatal(err)
				}
			}
			if _, err = d.ExecContext(t.Context(), tc.sql); err != nil {
				t.Fatal(err)
			}
			if err = run(); err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatal("wrong startup error", err)
			}
		})
	}
}

func TestListenError(t *testing.T) {
	standaloneCLI(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("LUKK_PORT", port)
	if err = run(); !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatal("bind error was not returned", err)
	}
}

func TestPeriodicPruneAndShutdown(t *testing.T) {
	var logs bytes.Buffer
	original := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(original) })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ticks := make(chan time.Time, 2)
	calls := 0
	srv := &http.Server{Addr: "127.0.0.1:0", Handler: http.NotFoundHandler()}
	// Exercise pruning on a listening server. Preloading ticks could let the
	// test cancel the context before the listener had even started.
	srv.BaseContext = func(net.Listener) context.Context {
		ticks <- time.Now()
		ticks <- time.Now()
		return ctx
	}
	err := serve(ctx, srv, ticks, func(c context.Context, days int) error {
		calls++
		if c != ctx || days != 30 {
			t.Error("wrong prune settings")
		}
		if calls == 1 {
			return errors.New("temporary failure")
		}
		cancel()
		return nil
	})
	if strings.Count(logs.String(), "prune failed:") != 1 || !strings.Contains(logs.String(), "prune failed: temporary failure") {
		t.Fatal("incorrect prune diagnostics", logs.String())
	}
	if err != nil || calls != 2 || !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatal("pruning did not recover or server did not stop", calls, err)
	}
}

func TestNamedResetBroker(t *testing.T) {
	standaloneCLI(t, "lukk:prune")
	t.Setenv("LUKK_RESET_BROKER", "a.b")
	if err := run(); err == nil || !strings.Contains(err.Error(), "LUKK_RESET_BROKER") {
		t.Fatal("invalid broker", err)
	}
	t.Setenv("LUKK_RESET_BROKER", "members")
	t.Setenv("LUKK_RESET_TTL", "900")
	t.Setenv("LUKK_RESET_THROTTLE", "0")
	cfg, err := configuration()
	if err != nil || cfg.ResetTTL != 900 || !cfg.NoResetThrottle || cfg.ResetTokens != (lukk.DatabaseResetTokens{Table: "lukk_resets_members"}) {
		t.Fatal("broker configuration", err)
	}
	for range 2 {
		if err := run(); err != nil {
			t.Fatal(err)
		}
	}
	d, err := database()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := t.Context()
	if ok, err := d.Schema().HasTable(ctx, "lukk_resets_members"); err != nil || !ok {
		t.Fatal("broker migration", err)
	}
	if _, err := d.Exec(ctx, "CREATE TABLE lukk_resets_taken (id INTEGER)"); err != nil {
		t.Fatal(err)
	}
	// Release does not use reset storage. Only the migration can report the conflict.
	os.Args = []string{"lukk", "lukk:release", "user@example.com", "--purpose=login"}
	t.Setenv("LUKK_RESET_BROKER", "taken")
	if err := run(); err == nil || !strings.Contains(err.Error(), "lukk_resets_taken") {
		t.Fatal("broker migration collision", err)
	}
}

func TestSQLiteDatabaseFallback(t *testing.T) {
	path := standaloneCLI(t)
	d, err := database()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}
