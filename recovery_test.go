//go:build integration

package lukk

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net/url"
	"sync"
	"testing"

	"github.com/pquerna/otp/totp"
	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/db"
)

func TestRecoveryModelActions(t *testing.T) {
	t.Parallel()
	var announced []EventKind
	f := setup(t, func(c *Config) {
		c.TwoFactor = true
		c.Hooks.OnEvent = func(_ context.Context, e Event) { announced = append(announced, e.Kind) }
	})
	ctx := t.Context()
	f.register(t)
	if seed, err := f.TwoFactorSecret(ctx, "1"); err != nil || seed != "" {
		t.Fatal("absent secret", err)
	}
	if _, err := f.RecoveryCodesRemaining(ctx, "2"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("missing account", err)
	}
	stored, err := f.GenerateRecoveryCodes(ctx, "1", 2)
	if err != nil || len(stored) != 2 {
		t.Fatal("trusted generation before enrollment", err)
	}
	_, err = f.RegenerateRecoveryCodes(ctx, "1")
	requireRefusal(t, err, 409, "two_factor")
	if ok, err := f.UseRecoveryCode(ctx, "1", stored[0]); err != nil || !ok {
		t.Fatal("trusted spend", err)
	}
	if removed, err := f.DisableTwoFactor(ctx, "1", ""); removed || err != nil {
		t.Fatal("unexpected factor", err)
	}
	if n, err := f.RecoveryCodesRemaining(ctx, "1"); n != 0 || err != nil {
		t.Fatal("residual codes", n, err)
	}
	enrolled, err := f.EnableTwoFactor(ctx, "1")
	if err != nil {
		t.Fatal(err)
	}
	if len(announced) != 0 {
		t.Fatal("premature authenticator events", announced)
	}
	uri, err := url.Parse(enrolled.URI)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := f.TwoFactorSecret(ctx, "1")
	if err != nil || seed != uri.Query().Get("secret") {
		t.Fatal("enrollment seed mismatch", err)
	}
	enabled := func() bool {
		u, err := f.cfg.Users.FindByID(f.db.Context(ctx), 1)
		if err != nil {
			t.Fatal(err)
		}
		return u.HasEnabledTwoFactor()
	}
	if enabled() {
		t.Fatal("pending enrollment reported active")
	}
	otp, err := totp.GenerateCode(seed, f.nowAt)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.ConfirmTwoFactor(ctx, "1", "client", otp); err != nil || !enabled() {
		t.Fatal("confirmation", err)
	}
	for size, want := range map[int]int{0: 1, 1: 1, 100: 100, 150: 100} {
		codes, err := f.GenerateRecoveryCodes(ctx, "1", size)
		if err != nil || len(codes) != want {
			t.Fatalf("size %d: generated %d, %v", size, len(codes), err)
		}
	}
	codes, err := f.GenerateRecoveryCodes(ctx, "1", 2)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{"", enrolled.RecoveryCodes[0], "never issued"} {
		if ok, err := f.UseRecoveryCode(ctx, "1", invalid); ok || err != nil {
			t.Fatal("invalid recovery", err)
		}
	}
	var wg sync.WaitGroup
	results := make(chan bool, 2)
	for range 2 {
		wg.Go(func() {
			ok, err := f.UseRecoveryCode(ctx, "1", codes[0])
			if err != nil {
				t.Error(err)
			}
			results <- ok
		})
	}
	wg.Wait()
	if <-results == <-results {
		t.Fatal("expected exactly one spend")
	}
	if n, err := f.RecoveryCodesRemaining(ctx, "1"); err != nil || n != 1 {
		t.Fatal("remaining", n, err)
	}
	f.cfg.Users = changedHandle{}
	if ok, err := f.UseRecoveryCode(ctx, "1", codes[1]); ok || err != nil {
		t.Fatal("spent after identity change", err)
	}
	f.cfg.TwoFactor = false
	if _, err := f.TwoFactorSecret(ctx, "1"); err == nil {
		t.Fatal("disabled provider disclosed a secret")
	}
}

type changedHandle struct{ DatabaseUsers }

func (u changedHandle) FindByID(ctx context.Context, id int64) (models.User, error) {
	row, err := u.DatabaseUsers.FindByID(ctx, id)
	if db.InTransaction(ctx) {
		row.Handle = secret()
	}
	return row, err
}

func TestRecoveryMissIsReadOnly(t *testing.T) {
	t.Parallel()
	var begins int
	d := failureDatabase(t, func(query string, _ []driver.NamedValue) error {
		if query == "BEGIN" {
			begins++
		}
		return nil
	})
	c := testConfig()
	c.TwoFactor = true
	c.EncryptionKey = []byte(secret()[:32])
	s, err := NewWithDatabase(d, c)
	if err != nil {
		t.Fatal(err)
	}
	serveFixture(t, s).register(t)
	if _, err = s.EnableTwoFactor(t.Context(), "1"); err != nil {
		t.Fatal(err)
	}
	before := begins
	if ok, err := s.UseRecoveryCode(t.Context(), "1", "missing"); ok || err != nil || before != begins {
		t.Fatal("incorrect guess opened a transaction", err)
	}
}

type cancelAfterSubjectCheck struct {
	SubjectUsers
	cancel  context.CancelFunc
	lookups int
}

func (u *cancelAfterSubjectCheck) ResolveSubject(ctx context.Context, subject string) (int64, error) {
	id, err := u.SubjectUsers.ResolveSubject(ctx, subject)
	u.lookups++
	if u.lookups == 2 { // The stored subject has just been checked against the requested one.
		u.cancel()
	}
	return id, err
}

func TestImportedRecoveryModel(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f, fault := faultFixture(t, func(c *Config) { importConfig(c); c.LoginTimebox = 0 })
	source := phpSource(t)
	now := f.nowAt.Unix()
	user := PHPUser{Subject: "42", Email: "user@example.com", PasswordHash: phpHash(t, "password"), EncryptedTOTP: source.EncryptString(importedSeed), Confirmed: &now, RecoveryHashes: []string{phpHash(t, "primary-code")}}
	if err := f.ImportPHP(ctx, PHPSnapshot{Guard: "api", Users: []PHPUser{user}}, source); err != nil {
		t.Fatal(err)
	}
	check, cancel := context.WithCancel(ctx)
	defer cancel()
	users := f.cfg.Users
	f.cfg.Users = &cancelAfterSubjectCheck{SubjectUsers: users.(SubjectUsers), cancel: cancel}
	if ok, err := f.UseRecoveryCode(check, "42", "primary-code"); ok || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled hash check", err)
	}
	f.cfg.Users = users
	fault.retry(t, "spend imported recovery code", func() error {
		ok, err := f.UseRecoveryCode(ctx, "42", "primary-code")
		if ok != (err == nil) {
			t.Fatal("inconsistent spend result", err)
		}
		return err
	})
	if ok, err := f.UseRecoveryCode(ctx, "42", "primary-code"); ok || err != nil {
		t.Fatal("duplicate imported spend", err)
	}
}
