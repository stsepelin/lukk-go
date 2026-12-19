//go:build integration

package lukk

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stsepelin/lukk-go/database/migrations"
	"github.com/stsepelin/lukk-go/models"
	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
)

const brokerTable = "broker_tokens"

func resetFixture(t *testing.T, d *db.DB, throttle int64) (*fixture, *PasswordReset) {
	t.Helper()
	in := &PasswordReset{"user@example.com", "", "replacement", "replacement"}
	f := setup(t, func(c *Config) {
		c.ResetDatabase = d
		c.ResetTokens = DatabaseResetTokens{Table: brokerTable}
		c.PasswordReset = true
		c.RateMultiplier = 100
		c.ResetTimebox = time.Millisecond
		c.ResetThrottle = throttle
		c.NoResetThrottle = throttle == 0
		c.ResetURL = c.Issuer + "/reset"
		c.Notify = func(_ context.Context, _, _, link string) error {
			u, err := url.Parse(link)
			if err == nil {
				in.Token = u.Query().Get("token")
			}
			return err
		}
	})
	return f, in
}

func TestResetStore(t *testing.T) {
	t.Parallel()
	checkResetStore(t, setup(t, nil).db)
}

// Exercise a standalone app with a separate reset database on each engine.
func checkResetStore(t *testing.T, d *db.DB) {
	t.Helper()
	ctx := t.Context()
	remote := d.Context(ctx)
	f, in := resetFixture(t, d, 5)
	access, _ := f.register(t)
	if data, err := f.ExportAccount(ctx, "1"); err != nil || data["password_reset"] != nil {
		t.Fatal("unpublished store", err)
	}
	if err := f.Prune(ctx, 30); err != nil {
		t.Fatal("unpublished reset store blocked pruning", err)
	}
	if err := migrations.CreateResetTokens(remote, brokerTable); err != nil {
		t.Fatal(err)
	}
	send := func() string {
		t.Helper()
		if err := f.SendResetLink(ctx, "client", in.Email); err != nil || in.Token == "" {
			t.Fatal("link", err)
		}
		return in.Token
	}
	first := send()
	var count int
	if err := f.row(ctx, "SELECT COUNT(*) FROM lukk_challenges WHERE kind='reset'").Scan(&count); err != nil || count != 0 {
		t.Fatal("local reset", count, err)
	}
	var hash, payload []byte
	if err := d.QueryRowContext(remote, "SELECT digest,payload FROM broker_tokens WHERE user_id=1").Scan(&hash, &payload); err != nil || !bytes.Equal(hash, f.bucket(first)) || !bytes.Equal(payload, digest(in.Email)) {
		t.Fatal("remote digests", err)
	}
	if data, err := f.ExportAccount(ctx, "1"); err != nil || data["password_reset"] == nil {
		t.Fatal("missing reset summary", err)
	}
	if send() != first {
		t.Fatal("ignored throttle")
	}
	f.nowAt = f.nowAt.Add(5 * time.Second)
	if send() == first {
		t.Fatal("ignored throttle boundary")
	}
	absent := func(token string) {
		t.Helper()
		if _, err := f.cfg.ResetTokens.Owner(remote, f.bucket(token)); !errors.Is(err, sql.ErrNoRows) {
			t.Fatal("expected revoked token", err)
		}
	}
	absent(first)
	if err := f.ChangePassword(ctx, "client", access, PasswordChange{"password", "changed-password", "changed-password"}); err != nil {
		t.Fatal(err)
	}
	absent(in.Token)
	expired := send()
	f.nowAt = f.nowAt.Add(time.Duration(f.cfg.ResetTTL+1) * time.Second)
	requireRefusal(t, f.ResetPassword(ctx, "client", *in), 422, "email")
	if err := f.Prune(ctx, 30); err != nil {
		t.Fatal(err)
	}
	absent(expired)
	link := send()
	result := make(chan error, 2)
	for range 2 {
		go func() { result <- f.ResetPassword(ctx, "client", *in) }()
	}
	a, b := <-result, <-result
	if a != nil {
		a, b = b, a
	}
	if a != nil {
		t.Fatal("neither reset succeeded", a, b)
	}
	requireRefusal(t, b, 422, "email")
	absent(link)
	last := send()
	other := models.Challenge{Digest: digest("another-token"), Kind: "reset", UserID: new(int64(2)), Created: f.nowAt.Unix(), Expires: f.nowAt.Unix() + 600, Payload: digest("other@example.test")}
	if err := f.cfg.ResetTokens.Replace(remote, other); err != nil {
		t.Fatal(err)
	}
	f.cfg.PasswordReset = false
	if err := f.DeleteAccount(ctx, "1"); err != nil {
		t.Fatal(err)
	}
	absent(last)
	if uid, err := f.cfg.ResetTokens.Owner(remote, other.Digest); uid != 2 || err != nil {
		t.Fatal("other account", uid, err)
	}
}

func TestResetStoreConfiguration(t *testing.T) {
	d := setup(t, nil).db
	for _, change := range []func(*Config){
		func(c *Config) { c.ResetTokens = DatabaseResetTokens{Table: "invalid.name"} },
		func(c *Config) { c.ResetTokens = (*DatabaseResetTokens)(nil) },
		func(c *Config) { c.ResetDatabase = d },
		func(c *Config) { c.ResetDatabase = d; c.ResetConnection = "both" },
		func(c *Config) { c.ResetThrottle = -1 },
		func(c *Config) { c.NoResetThrottle = true; c.ResetThrottle = 1 },
	} {
		c := testConfig()
		change(&c)
		if _, err := configure(c); err == nil {
			t.Fatal("invalid broker configuration")
		}
	}
	c := testConfig()
	c.ResetTokens = &DatabaseResetTokens{}
	if srv, err := configure(c); err != nil || !srv.cfg.usesChallengeResets() {
		t.Fatal("default store pointer", err)
	}
	c.ResetConnection = "missing"
	c.ResetTokens = DatabaseResetTokens{Table: brokerTable}
	if _, err := NewWithDatabase(d, c); err == nil {
		t.Fatal("named broker without app")
	}
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	app, err := laravel.New(laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: c}}})
	if app != nil {
		defer app.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "unknown reset connection") {
		t.Fatal("missing connection", err)
	}
}

func TestResetStoreFailures(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	var fail string
	d := failureDatabase(t, func(query string, _ []driver.NamedValue) error {
		if fail != "" && (query == fail || strings.HasPrefix(strings.ToLower(query), fail) && strings.Contains(query, brokerTable)) {
			return errInjectedIO
		}
		return nil
	})
	remote := d.Context(ctx)
	if err := migrations.CreateResetTokens(remote, brokerTable); err != nil {
		t.Fatal(err)
	}
	f, in := resetFixture(t, d, 0)
	access, _ := f.register(t)
	check := func(err error) {
		t.Helper()
		if !errors.Is(err, errInjectedIO) {
			t.Fatalf("expected failure during %s, got %v", fail, err)
		}
	}
	for _, stage := range []string{"BEGIN", "select", "delete", "insert", "COMMIT"} {
		fail = stage
		check(f.SendResetLink(ctx, "client", in.Email))
		if in.Token != "" {
			t.Fatal("uncommitted link delivered")
		}
	}
	fail = ""
	if err := f.SendResetLink(ctx, "client", in.Email); err != nil {
		t.Fatal(err)
	}
	old := *in
	if err := f.SendResetLink(ctx, "client", in.Email); err != nil || in.Token == old.Token {
		t.Fatal("throttle disabled", err)
	}
	requireRefusal(t, f.ResetPassword(ctx, "client", old), 422, "email")
	fail = "BEGIN"
	_, err := f.ExportAccount(ctx, "1")
	check(err)
	check(f.Prune(ctx, 30))
	if err := f.ChangePassword(ctx, "client", access, PasswordChange{"password", "new-secret", "new-secret"}); err != nil {
		t.Fatal("unavailable broker blocked password change", err)
	}
	check(f.DeleteAccount(ctx, "1"))
	for _, stage := range []string{"select", "BEGIN", "delete", "COMMIT"} {
		fail = stage
		check(f.ResetPassword(ctx, "client", *in))
	}
	fail = "delete"
	check(f.Prune(ctx, 30))
	fail = ""
	if login, err := f.Attempt(ctx, "client", in.Email, "new-secret"); err != nil || login.Pair == nil {
		t.Fatal("lost changed password", err)
	}
	if err := f.ResetPassword(ctx, "client", *in); err != nil {
		t.Fatal("lost pending link", err)
	}
}

type resetOwnerHint struct {
	DatabaseResetTokens
	lookup func() int64
}

func (r resetOwnerHint) Owner(context.Context, []byte) (int64, error) { return r.lookup(), nil }

func TestResetStoreRechecksUnderLock(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	d := setup(t, nil).db
	if err := migrations.CreateResetTokens(d.Context(ctx), brokerTable); err != nil {
		t.Fatal(err)
	}
	f, in := resetFixture(t, d, 0)
	f.register(t)
	if err := f.SendResetLink(ctx, "client", in.Email); err != nil {
		t.Fatal(err)
	}
	store := f.cfg.ResetTokens.(DatabaseResetTokens)
	tx, err := f.begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	func() {
		defer tx.Rollback()
		a, err := tx.resetContext()
		if err != nil {
			t.Fatal(err)
		}
		b, err := tx.resetContext()
		if err != nil || !db.InTransaction(a) || db.From(a) != db.From(b) {
			t.Fatal("broker transaction not reused", err)
		}
		if err := store.Replace(a, models.Challenge{}); err == nil {
			t.Fatal("invalid record accepted")
		}
		if ok, err := store.Consume(b, 1, f.bucket(in.Token), digest("changed@example.com"), f.nowAt); err != nil || ok {
			t.Fatal("wrong email", err)
		}
	}()
	f.cfg.ResetTokens = resetOwnerHint{store, func() int64 { return 1234 }}
	requireRefusal(t, f.ResetPassword(ctx, "client", *in), 422, "email")
	f.cfg.ResetTokens = resetOwnerHint{store, func() int64 {
		f.nowAt = f.nowAt.Add(time.Duration(f.cfg.ResetTTL)*time.Second + time.Nanosecond)
		return 1
	}}
	requireRefusal(t, f.ResetPassword(ctx, "client", *in), 422, "email")
}

func TestResetStoreAddressChange(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	d := setup(t, nil).db
	if err := migrations.CreateResetTokens(d.Context(ctx), brokerTable); err != nil {
		t.Fatal(err)
	}
	f, in := resetFixture(t, d, 60)
	f.register(t)
	if err := f.SendResetLink(ctx, "client", in.Email); err != nil {
		t.Fatal(err)
	}
	old := *in
	in.Email = "new@example.com"
	if _, err := db.Exec(f.db.Context(ctx), "UPDATE lukk_users SET email=? WHERE id=1", in.Email); err != nil {
		t.Fatal(err)
	}
	if data, err := f.ExportAccount(ctx, "1"); err != nil || data["password_reset"] != nil {
		t.Fatal("previous email disclosed", err)
	}
	requireRefusal(t, f.ResetPassword(ctx, "client", *in), 422, "email")
	requireRefusal(t, f.ResetPassword(ctx, "client", old), 422, "email")
	if err := f.SendResetLink(ctx, "client", in.Email); err != nil || old.Token == in.Token {
		t.Fatal("old address throttled new one", err)
	}
	for _, g := range []struct {
		cfg    Config
		shared bool
	}{
		{Config{Guard: "same"}, true},
		{Config{Guard: "other", Connection: "isolated"}, false},
		{Config{Guard: "explicit", ResetTokens: DatabaseResetTokens{}}, false},
	} {
		c := g.cfg
		if err := c.inheritGuard(f.cfg); err != nil {
			t.Fatal(err)
		}
		if (c.ResetDatabase == d && c.ResetTokens == f.cfg.ResetTokens) != g.shared {
			t.Fatal("incorrect broker inheritance", c.Guard)
		}
	}
	if err := f.ResetPassword(ctx, "client", *in); err != nil {
		t.Fatal(err)
	}
}

func TestPasswordChangeUsesSelectedBroker(t *testing.T) {
	ctx := t.Context()
	f, in := resetFixture(t, nil, 60)
	local := f.db.Context(ctx)
	access, _ := f.register(t)
	ordinary := DatabaseResetTokens{}
	record := models.Challenge{Digest: digest("independent-token"), Kind: "reset", UserID: new(int64(1)), Created: f.nowAt.Unix(), Expires: f.nowAt.Unix() + 600, Payload: digest(in.Email)}
	if err := ordinary.Replace(local, record); err != nil {
		t.Fatal(err)
	}
	change := func(old, newPassword string) {
		t.Helper()
		if err := f.ChangePassword(ctx, "client", access, PasswordChange{old, newPassword, newPassword}); err != nil {
			t.Fatal(err)
		}
		if id, err := ordinary.Owner(local, record.Digest); err != nil || id != 1 {
			t.Fatal("touched another broker", err)
		}
	}
	change("password", "before-publish")
	if err := migrations.CreateResetTokens(local, brokerTable); err != nil {
		t.Fatal(err)
	}
	if err := f.SendResetLink(ctx, "client", in.Email); err != nil {
		t.Fatal(err)
	}
	change("before-publish", "after-publish")
	requireRefusal(t, f.ResetPassword(ctx, "client", *in), 422, "email")
	if err := f.SendResetLink(ctx, "client", in.Email); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(local, "CREATE TRIGGER unavailable BEFORE DELETE ON broker_tokens BEGIN SELECT RAISE(ABORT,'offline'); END"); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(old)
	change("after-publish", "broker-offline")
	if !strings.Contains(logs.String(), "could not invalidate a pending reset") {
		t.Fatal("missing broker outage diagnostic")
	}
	if login, err := f.Attempt(ctx, "client", in.Email, "broker-offline"); err != nil || login.Pair == nil {
		t.Fatal("password change lost", err)
	}
}

func TestResetPruningAtDeadline(t *testing.T) {
	for _, name := range []string{"shared", "dedicated"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			f, in := resetFixture(t, nil, 60)
			if name == "shared" {
				f.cfg.ResetTokens = DatabaseResetTokens{}
			} else if err := migrations.CreateResetTokens(f.db.Context(ctx), brokerTable); err != nil {
				t.Fatal(err)
			}
			f.register(t)
			for _, extra := range []time.Duration{0, time.Nanosecond} {
				if err := f.SendResetLink(ctx, "client", in.Email); err != nil {
					t.Fatal(err)
				}
				f.nowAt = f.nowAt.Add(time.Duration(f.cfg.ResetTTL)*time.Second + extra)
				if err := f.Prune(ctx, 30); err != nil {
					t.Fatal(err)
				}
				data, err := f.ExportAccount(ctx, "1")
				if err != nil || (data["password_reset"] != nil) != (extra == 0) {
					t.Fatal("pruning at deadline", extra, err)
				}
				err = f.ResetPassword(ctx, "client", *in)
				if extra == 0 {
					if err != nil {
						t.Fatal("reset at deadline", err)
					}
				} else {
					requireRefusal(t, err, 422, "email")
				}
			}
		})
	}
}

// Establish a repeatable-read snapshot before an independent login
// commits. The reset has not acquired its account lock yet.
type resetDuringSignIn struct {
	DatabaseResetTokens
	signIn func(int64) error
}

func (r resetDuringSignIn) Owner(ctx context.Context, hash []byte) (int64, error) {
	id, err := r.DatabaseResetTokens.Owner(ctx, hash)
	if err == nil {
		err = r.signIn(id)
	}
	return id, err
}

func checkResetRevocationSnapshot(t *testing.T, d *db.DB) {
	t.Helper()
	ctx := t.Context()
	denies := newSessionDenylist()
	c := testConfig()
	c.Denylist = denies
	c.PasswordReset = true
	c.ResetURL = "https://example.test/reset"
	const email = "concurrent-reset@example.test"
	in := PasswordReset{Email: email, Password: "replacement", PasswordConfirmation: "replacement"}
	c.Notify = func(_ context.Context, _, _, link string) error {
		u, err := url.Parse(link)
		if err == nil {
			in.Token = u.Query().Get("token")
		}
		return err
	}
	var f *fixture
	var familyID string
	c.ResetTokens = resetDuringSignIn{signIn: func(id int64) error {
		pair, err := f.StartSession(ctx, id, nil)
		if err == nil {
			familyID = f.verify(pair.AccessToken).Family
		}
		return err
	}}
	s, err := NewWithDatabase(d, c)
	if err != nil {
		t.Fatal(err)
	}
	f = serveFixture(t, s)
	if _, err = f.Register(ctx, "client", Registration{Name: "Concurrent", Email: email, Password: "password", PasswordConfirmation: "password"}); err != nil {
		t.Fatal(err)
	}
	if err = f.SendResetLink(ctx, "client", email); err != nil || in.Token == "" {
		t.Fatal("reset delivery", err)
	}
	if err = f.ResetPassword(ctx, "client", in); err != nil {
		t.Fatal(err)
	}
	var revoked bool
	if err = f.row(ctx, "SELECT revoked IS NOT NULL FROM lukk_families WHERE id=?", familyID).Scan(&revoked); err != nil || !revoked || denies.families[familyID].IsZero() {
		t.Fatal("password reset missed session committed before account lock", err)
	}
}

func TestResetRecordValidationBeforeReplacement(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	f.register(t)
	ctx := f.db.Context(t.Context())
	store := DatabaseResetTokens{}
	record := models.Challenge{Digest: digest("secret"), Payload: digest("user@example.com"), Kind: "reset", UserID: new(int64(1)), Created: 10, Expires: 11}
	if err := store.Replace(ctx, record); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*models.Challenge){
		"no owner":        func(r *models.Challenge) { r.UserID = nil },
		"zero owner":      func(r *models.Challenge) { r.UserID = new(int64) },
		"wrong kind":      func(r *models.Challenge) { r.Kind = "otp" },
		"invalid digest":  func(r *models.Challenge) { r.Digest = r.Digest[:31] },
		"invalid payload": func(r *models.Challenge) { r.Payload = r.Payload[:31] },
		"no lifetime":     func(r *models.Challenge) { r.Expires = r.Created },
	} {
		t.Run(name, func(t *testing.T) {
			r := record
			change(&r)
			if err := store.Replace(ctx, r); err == nil || err.Error() != "invalid password reset record" {
				t.Fatal(err)
			}
			if id, err := store.Owner(ctx, record.Digest); err != nil || id != 1 {
				t.Fatal("lost existing token", id, err)
			}
		})
	}
}

func TestResetStoreBoundaries(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	tx, err := f.begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	cfg := testConfig()
	cfg.ResetDatabase = tx.DB
	if err := cfg.validateResetStore(); err == nil || err.Error() != "reset database must be a pool without a named connection" {
		t.Fatal(err)
	}
	cfg.ResetDatabase = f.db
	cfg.ResetConnection = "conflict"
	if err := cfg.validateResetStore(); err == nil || err.Error() != "reset database must be a pool without a named connection" {
		t.Fatal(err)
	}
	if err := (DatabaseResetTokens{Table: brokerTable}).DeleteForUser(tx.ctx, 1); err != nil {
		t.Fatal("missing broker table", err)
	}
}

func TestNoResetThrottleAfterClockRollback(t *testing.T) {
	t.Parallel()
	sent := 0
	f := setup(t, func(c *Config) {
		c.PasswordReset = true
		c.NoResetThrottle = true
		c.ResetTimebox = time.Millisecond
		c.ResetURL = c.Issuer + "/reset"
		c.Notify = func(context.Context, string, string, string) error { sent++; return nil }
	})
	f.register(t)
	for range 2 {
		if err := f.SendResetLink(t.Context(), "client", "user@example.com"); err != nil {
			t.Fatal(err)
		}
		f.nowAt = f.nowAt.Add(-time.Second)
	}
	if sent != 2 {
		t.Fatal("disabled throttle suppressed request", sent)
	}
}
