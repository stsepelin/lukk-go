//go:build integration

package lukk

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stsepelin/lukk-go/models"
	"golang.org/x/crypto/bcrypt"
)

func TestCredentialSnapshot(t *testing.T) {
	t.Parallel()
	a := account{handle: "one", subject: "user", password: []byte("original")}
	if !a.sameCredential(&a) {
		t.Fatal("same credential refused")
	}
	for name, change := range map[string]func(*account){
		"different handle":   func(c *account) { c.handle = "two" },
		"different subject":  func(c *account) { c.subject = "new" },
		"different password": func(c *account) { c.password = []byte("changed") },
	} {
		t.Run(name, func(t *testing.T) {
			other := a
			change(&other)
			if a.sameCredential(&other) {
				t.Fatal("accepted changed credential")
			}
		})
	}
}

func TestPasswordVerificationWork(t *testing.T) {
	t.Parallel()
	hash, err := bcrypt.GenerateFromPassword([]byte("password"), 4)
	if err != nil {
		t.Fatal(err)
	}
	s, err := configure(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	q := request{Server: s}
	for _, candidate := range []string{"", "x\x00y", strings.Repeat("a", 256)} {
		if got, _ := q.matchPassword(func(string, string) bool { t.Fatal("checked invalid password"); return true }, hash, candidate, true); got != "" {
			t.Fatal("accepted invalid password")
		}
	}
	// Laravel stores $2y$ and should upgrade the Go bcrypt prefix even at equal cost.
	q.checkPassword(t.Context(), hash, "password", false)
	if q.hashed != nil {
		t.Fatal("step-up scheduled a rehash")
	}
	q.checkPassword(t.Context(), hash, "password", true)
	if !strings.HasPrefix(string(q.hashed), "$2y$") {
		t.Fatal("missing same-cost normalization")
	}
	old := Argon2idOptions{Memory: 19456, Time: 2, Threads: 1}
	maker := Server{cfg: Config{PasswordDriver: "argon2id", Argon2id: old}}
	argon, err := maker.makePassword(t.Context(), "password")
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("x", 82)
	for _, tc := range []struct {
		name, driver string
		stored       []byte
		params       Argon2idOptions
		lengths      []int
	}{
		{"bcrypt dummy", "bcrypt", nil, old, []int{72}},
		{"argon dummy", "argon2id", nil, old, []int{82}},
		{"argon to bcrypt padding", "bcrypt", []byte(argon), Argon2idOptions{}, []int{82, 72}},
		{"current argon", "argon2id", []byte(argon), old, []int{82}},
		{"argon work increase", "argon2id", []byte(argon), Argon2idOptions{Memory: 19456, Time: 3, Threads: 1}, []int{82, 82}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q.cfg.PasswordDriver, q.cfg.Argon2id = tc.driver, tc.params
			var lengths []int
			q.matchPassword(func(value, _ string) bool { lengths = append(lengths, len(value)); return false }, tc.stored, long, true)
			if !slices.Equal(lengths, tc.lengths) {
				t.Fatal(lengths)
			}
		})
	}
}

type failLoginLookup struct{ DatabaseUsers }

func (failLoginLookup) FindByIdentifier(context.Context, string, string) (models.User, error) {
	return models.User{}, errInjectedIO
}

func TestRegistrationValidationAvoidsUnrelatedLookups(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { c.Users = failLoginLookup{} })
	for _, custom := range []bool{false, true} {
		email := "invalid"
		if custom {
			email = "user@example.com"
			f.cfg.Hooks.RegisterUsing = func(context.Context, *models.User, map[string]any) error { return nil }
		}
		_, err := f.Register(t.Context(), "client", Registration{Email: email, Name: "User", Password: "x"})
		var refusal *AuthError
		if !errors.As(err, &refusal) || refusal.Status != 422 {
			t.Fatal("unnecessary duplicate check", err)
		}
	}
}

func TestEmptyCredentialNeverAuthorizesStepUp(t *testing.T) {
	t.Parallel()
	q := request{Server: &Server{}, claims: &claims{}, a: &account{}}
	for _, stored := range [][]byte{nil, {}, []byte("not-checked")} {
		q.a.password = stored
		if refusal, err := q.stepUp("password"); err != nil || refusal == nil || refusal.Status != 422 {
			t.Fatal(refusal, err)
		}
	}
}

func TestResponseWorkKinds(t *testing.T) {
	t.Parallel()
	if (&request{}).hasAfterCommitWork() {
		t.Fatal("empty request scheduled work")
	}
	for _, q := range []request{{events: []Event{{}}}, {frameworkEvents: []any{"event"}}, {after: func(context.Context) error { return nil }}} {
		if !q.hasAfterCommitWork() {
			t.Fatal("missing work")
		}
	}
}

func TestPasswordResetThrottleExactExpiry(t *testing.T) {
	t.Parallel()
	sent := 0
	f := setup(t, func(c *Config) {
		c.PasswordReset = true
		c.ResetThrottle = 5
		c.ResetTimebox = time.Millisecond
		c.ResetURL = c.Issuer + "/reset"
		c.Notify = func(context.Context, string, string, string) error { sent++; return nil }
	})
	f.register(t)
	for _, delay := range []int{0, 5} {
		f.nowAt = f.nowAt.Add(time.Duration(delay) * time.Second)
		if err := f.SendResetLink(t.Context(), "client", "user@example.com"); err != nil {
			t.Fatal(err)
		}
	}
	if sent != 2 {
		t.Fatal("throttle at exact expiry", sent)
	}
}

type observedLockouts struct {
	LockoutRepository
	row                    models.Lockout
	finds, locks, releases int
}

func (s *observedLockouts) Find(context.Context, LockoutSubject) (models.Lockout, error) {
	s.finds++
	return s.row, nil
}
func (s *observedLockouts) Lock(context.Context, LockoutSubject, int64) (models.Lockout, error) {
	s.locks++
	return s.row, nil
}
func (s *observedLockouts) Release(context.Context, LockoutSubject) error { s.releases++; return nil }
func (s *observedLockouts) RecordFailure(context.Context, LockoutSubject, models.Lockout) error {
	return nil
}

func TestCounterLifecycle(t *testing.T) {
	t.Parallel()
	store := &observedLockouts{LockoutRepository: DatabaseLockouts{}}
	f := setup(t, func(c *Config) { c.Lockouts = store; c.DisableLockout = true; c.LoginTimebox = time.Millisecond })
	f.register(t)
	if _, err := f.Attempt(t.Context(), "client", "user@example.com", "password"); err != nil || store.finds != 0 {
		t.Fatal("disabled lockout read", err)
	}
	// A legacy store without attempt reservations must also refuse partial matches.
	prefix := strings.Repeat("x", 72)
	hash := phpHash(t, prefix)
	if _, err := f.db.Exec(t.Context(), "UPDATE lukk_users SET password=? WHERE id=1", []byte(hash)); err != nil {
		t.Fatal(err)
	}
	_, err := f.Attempt(t.Context(), "client", "user@example.com", prefix+"more")
	requireRefusal(t, err, 422, "email")
	store.releases = 0
	f.cfg.LockoutAttempts = 3
	f.cfg.ReleaseAfter = 5
	tx, err := f.begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	now := f.now().Unix()
	q := request{Server: f.Server, a: &account{id: 1}, tx: tx, now: now, body: object{}}
	if ok, err := q.loginAttempt(true); err != nil || ok {
		t.Fatal("missing custom identity", ok, err)
	}
	q.customID = 1
	if ok, err := q.loginAttempt(true); err != nil || !ok || store.releases != 0 {
		t.Fatal("released empty counter", ok, err)
	}
	store.row = models.Lockout{Attempts: 3, Locked: new(now - 6)}
	if ok, err := q.authenticate("confirm", false); ok || err != nil || store.releases != 1 {
		t.Fatal("expired counter was not cleared", err)
	}
	q.a = nil
	if _, err := q.clearCounters("confirm", "user@example.com"); err != nil || store.releases != 1 {
		t.Fatal("step-up cleared login identifier", err)
	}
}

func TestUpgradeRefusesChangedCredentialAfterWriteFailure(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	f.register(t)
	tx, err := f.begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	q := request{Server: f.Server, tx: tx, a: &account{id: 1, password: []byte("stale")}, hashed: []byte("replacement")}
	if err = q.upgradePassword(); err == nil {
		t.Fatal("ignored credential change during optional upgrade")
	}
}

func TestPasswordChangeRecheckConditions(t *testing.T) {
	t.Parallel()
	q := request{}
	if q.canRecheckPassword() {
		t.Fatal("unchecked password may be retried")
	}
	q.checked = []byte("encoded")
	q.partialMatch = true
	if q.canRecheckPassword() {
		t.Fatal("partial match may be retried")
	}
	q.partialMatch = false
	if !q.canRecheckPassword() {
		t.Fatal("full match cannot be retried")
	}
	unauthorized := unauthenticatedError()
	if !q.missingPasswordOwner("password", true, unauthorized) ||
		q.missingPasswordOwner("confirm", true, unauthorized) ||
		q.missingPasswordOwner("password", false, unauthorized) ||
		q.missingPasswordOwner("password", true, &AuthError{Status: 403}) ||
		q.missingPasswordOwner("password", true, errors.New("read error")) {
		t.Fatal("unexpected missing account classification")
	}
	q.a = &account{}
	if q.missingPasswordOwner("password", true, unauthorized) {
		t.Fatal("existing account classified as missing")
	}
}
