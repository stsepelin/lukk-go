//go:build integration

package lukk

import (
	"context"
	"errors"
	"maps"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
)

// PHP stores wall time. Check the same three observable outcomes with
// Go's Unix timestamps, including a one-second disagreement between hosts.
func TestRefreshDuringRepeatedHour(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		zone, utc string
		delta     time.Duration
		reuse     bool
	}{
		{"America/New_York", "2026-11-01T06:59:50Z", 15 * time.Second, false},
		{"Europe/Tallinn", "2026-10-25T00:59:50Z", 40*time.Minute + 10*time.Second, true},
		{"Europe/Tallinn", "2026-10-25T01:30:05Z", -time.Second, false},
	} {
		t.Run(tc.utc, func(t *testing.T) {
			zone, err := time.LoadLocation(tc.zone)
			if err != nil {
				t.Fatal(err)
			}
			at, err := time.Parse(time.RFC3339, tc.utc)
			if err != nil {
				t.Fatal(err)
			}
			reuse := false
			f := setup(t, func(c *Config) { c.Grace = 30; c.NoClaimDeadline = true; c.OnReuse = func(string) { reuse = true } })
			f.nowAt = at.In(zone)
			_, token := f.register(t)
			first, err := f.RotateRefreshToken(t.Context(), token)
			if err != nil {
				t.Fatal(err)
			}
			f.nowAt = f.nowAt.Add(tc.delta)
			second, err := f.RotateRefreshToken(t.Context(), token)
			if reuse != tc.reuse {
				t.Fatal("wrong replay decision", reuse, err)
			}
			if tc.reuse {
				if !errors.Is(err, ErrInvalidRefreshToken) {
					t.Fatal(err)
				}
				if _, err = f.RotateRefreshToken(t.Context(), first.RefreshToken); err == nil {
					t.Fatal("replay left live family")
				}
			} else if err != nil || second.RefreshToken == first.RefreshToken {
				t.Fatal("sibling refresh", err)
			}
		})
	}
}

func TestGuestJSONWithoutAccept(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	r := httptest.NewRequest("GET", "/auth/account/export", nil)
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	if w.Code != 401 || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") || w.Header().Get("Location") != "" {
		t.Fatal(w.Code, w.Header())
	}
}

func TestIdentifierRespellings(t *testing.T) {
	t.Parallel()
	checkIdentifierRespellings(t, setup(t, nil).db)
}

// Exercise the PHP concurrency dataset against actual database collations.
// A variation that passes syntax validation must not gain a fresh budget.
func checkIdentifierRespellings(t *testing.T, d *db.DB) {
	t.Helper()
	c := testConfig()
	c.Limits = map[string]RateLimit{"account": {Attempts: 3, DecaySeconds: 60}, "login": {Attempts: 500, DecaySeconds: 60}}
	f, err := NewWithDatabase(d, c)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	const email = "victim@example.com"
	if _, err = f.Register(ctx, "client", Registration{Name: "Victim", Email: email, Password: "password", PasswordConfirmation: "password"}); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		_, err = f.Attempt(ctx, "client", email, "wrong")
		requireRefusal(t, err, 422, "email")
	}
	for _, id := range []string{email, "vic\u200dtim@example.com", "vic\u200ctim@example.com", "victim\u20e3@example.com"} {
		result, err := f.Attempt(ctx, "another", id, "password")
		if result.Pair != nil {
			t.Fatal("bypassed account cap")
		}
		requireRefusal(t, err, 429, "")
	}
	for _, id := range []string{email + "\x00x", "victim\u200b@example.com", "victim\u034f@example.com", email + "\u3000", "vi\u0301ctim@example.com", "v\u1d35ctim@example.com", "vi\u2102tim@example.com", "v\u0365ctim@example.com", "victim\u0903@example.com"} {
		result, err := f.Attempt(ctx, "another", id, "password")
		var refusal *AuthError
		if result.Pair != nil || !errors.As(err, &refusal) || refusal.Status != 422 && refusal.Status != 429 {
			t.Fatalf("identifier %q bypassed cap: %v", id, err)
		}
	}
}

func TestRecoveryCodeFormat(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { c.TwoFactor = true; c.RecoveryCodes = 50 })
	f.register(t)
	factor, err := f.EnableTwoFactor(t.Context(), "1")
	if err != nil {
		t.Fatal(err)
	}
	pattern := regexp.MustCompile("^[A-Za-z0-9]{10}-[A-Za-z0-9]{10}$")
	seen := make(map[string]bool)
	for _, code := range factor.RecoveryCodes {
		if !pattern.MatchString(code) || seen[code] {
			t.Fatal("unexpected or repeated recovery code")
		}
		seen[code] = true
	}
	if len(seen) != 50 {
		t.Fatal("wrong number of recovery codes")
	}
}

func TestResetPasswordRequestRules(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	valid := object{"email": "ada@example.test", "token": strings.Repeat("t", 60), "password": "new-password-123", "password_confirmation": "new-password-123"}
	q := request{Server: f.Server, body: valid}
	if fields := mustPasswordErrors(t, &q, "reset"); len(fields) > 0 {
		t.Fatal(fields)
	}
	for _, tc := range []struct {
		name, field string
		value       any
		message     string
	}{
		{"token required", "token", nil, "required"},
		{"token type", "token", []string{"x"}, "string"},
		{"token length", "token", strings.Repeat("t", 256), "255"},
		{"email required", "email", nil, "required"},
		{"email type", "email", []string{"x"}, "string"},
		{"email syntax", "email", "not-an-email", "valid email"},
		{"email length", "email", strings.Repeat("a", 250) + "@x.com", "255"},
		{"email NUL", "email", "ada@example.test\x00x", "format"},
		{"password required", "password", nil, "required"},
		{"password confirmation", "password_confirmation", "mismatch", "confirmation"},
		{"password length", "password", strings.Repeat("a", 256), "255"},
		{"password NUL", "password", "new-pass\x00word-123", "format"},
		{"password policy", "password", "short", "at least 8"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q.body = maps.Clone(valid)
			q.body[tc.field] = tc.value
			field := tc.field
			if field == "password" {
				q.body["password_confirmation"] = tc.value
			}
			if field == "password_confirmation" {
				field = "password"
			}
			messages := mustPasswordErrors(t, &q, "reset").Messages(field)
			if !strings.Contains(strings.Join(messages, " "), tc.message) {
				t.Fatalf("missing %q error: %v", tc.message, messages)
			}
		})
	}
}

// Give Laravel a real read pool whose schema is up to date but whose rows
// are missing. Neither the pre-hash read nor refresh hooks may depend on it.
func TestAuthenticationWithLaggingReplica(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	writer := "sqlite://" + filepath.Join(dir, "writer.sqlite")
	reader := "sqlite://" + filepath.Join(dir, "reader.sqlite")
	for _, dsn := range []string{writer, reader} {
		d, err := Connect(dsn)
		if err != nil {
			t.Fatal(err)
		}
		err = MigrateDatabase(ctx, d)
		d.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	d, err := db.Open(db.Config{URL: writer, ReadHosts: []string{reader}, Sticky: config.NeverSticky}, sqlite.Driver)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	cfg := testConfig()
	s, err := NewWithDatabase(d, cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Register(ctx, "client", Registration{Email: "user@example.com", Name: "User", Password: "password", PasswordConfirmation: "password"})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := db.SelectOne[int](d.Context(ctx), "SELECT count(*) FROM lukk_users"); err != nil || n != 0 {
		t.Fatal("replica must be empty", n, err)
	}
	login, err := s.Attempt(ctx, "client", "user@example.com", "password")
	if err != nil || login.Pair == nil {
		t.Fatal("login read stale user", err)
	}
	s.cfg.Hooks.AbilitiesUsing = func(ctx context.Context, in TokenContext) ([]string, error) {
		count, err := db.SelectOne[int](ctx, "SELECT count(*) FROM lukk_users WHERE id=?", in.UserID)
		if err != nil || count != 1 {
			t.Fatal("grant callback missed writer row", count, err)
		}
		return []string{"orders.read"}, nil
	}
	next, err := s.RotateRefreshToken(ctx, login.Pair.RefreshToken)
	if err != nil {
		t.Fatal("refresh read stale family", err)
	}
	claims, err := s.Verify(ctx, next.AccessToken)
	if err != nil || claims == nil || claims.Scope != "orders.read" {
		t.Fatal("rotated token lost grant", err)
	}
}

func TestResolveRotationTime(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		zone, read             string
		readerDelta, wantDelta time.Duration
	}{
		{"America/New_York", "2026-11-01T05:30:00Z", time.Hour - 5*time.Second, time.Hour},
		{"America/New_York", "2026-11-01T05:30:00Z", time.Hour - 6*time.Second, 0},
		{"Europe/Tallinn", "2026-10-25T01:30:00Z", -5 * time.Second, 0},
		{"Europe/Tallinn", "2026-10-25T01:30:00Z", -time.Hour, -time.Hour},
		{"Europe/Tallinn", "2026-10-25T01:30:00Z", -2 * time.Hour, 0},
		{"Australia/Lord_Howe", "2026-04-04T14:45:00Z", 30 * time.Minute, 30 * time.Minute},
		{"America/New_York", "2026-03-08T07:30:00Z", time.Hour, 0},
		{"UTC", "2026-11-01T01:30:00Z", time.Hour, 0},
	} {
		loc, err := time.LoadLocation(tc.zone)
		if err != nil {
			t.Fatal(err)
		}
		read, err := time.Parse(time.RFC3339, tc.read)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := ResolveRotationTime(read.In(loc), read.Add(tc.readerDelta)), read.Add(tc.wantDelta).Unix(); got != want {
			t.Errorf("%s read %s with clock offset %v: got %d, want %d", tc.zone, tc.read, tc.readerDelta, got, want)
		}
	}
}
