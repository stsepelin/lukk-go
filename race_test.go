//go:build integration

package lukk

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/db"
)

func TestSessionRaces(t *testing.T) {
	f := setup(t, func(c *Config) { c.LoginTimebox = time.Millisecond; c.LockoutAttempts = 3; c.RateMultiplier = 10 })
	sessionRaces(t, f)
}

func parallelResponses(n int, send func(int) *httptest.ResponseRecorder) []*httptest.ResponseRecorder {
	out := make([]*httptest.ResponseRecorder, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { <-start; out[i] = send(i) })
	}
	close(start)
	wg.Wait()
	return out
}

func sessionRaces(t *testing.T, f *fixture) {
	t.Helper()
	var winners int
	for _, r := range parallelResponses(6, func(_ int) *httptest.ResponseRecorder { return f.send("POST", "/auth/register", creds(), "", "") }) {
		switch r.Code {
		case 200:
			winners++
		case 422:
		default:
			t.Fatalf("registration returned %d", r.Code)
		}
	}
	if winners != 1 {
		t.Fatalf("expected one successful registration, got %d", winners)
	}
	pair := f.call(t, 200, "POST", "/auth/login", creds(), "", "")
	token := pair["refresh_token"].(string)
	a := pair["access_token"].(string)
	results := parallelResponses(5, func(i int) *httptest.ResponseRecorder {
		if i == 0 {
			return f.send("DELETE", "/auth/sessions", nil, a, "")
		}
		return f.send("POST", "/auth/refresh", object{"refresh_token": token}, "", "")
	})
	for i, r := range results {
		if i == 0 && r.Code != 204 || i > 0 && r.Code != 401 && r.Code != 200 {
			t.Fatalf("concurrent revocation %d returned %d", i, r.Code)
		}
	}
	var active int
	if err := f.row(t.Context(), "SELECT count(*) FROM lukk_families WHERE revoked IS NULL").Scan(&active); err != nil || active != 0 {
		t.Fatal("session survived revocation", err)
	}
	wrong := creds()
	wrong["password"] = "wrong"
	verified := 0
	for _, r := range parallelResponses(8, func(_ int) *httptest.ResponseRecorder { return f.send("POST", "/auth/login", wrong, "", "") }) {
		if r.Code == 422 {
			verified++
		}
		if r.Code != 422 && r.Code != 423 {
			t.Fatalf("concurrent login %d", r.Code)
		}
	}
	if verified != f.cfg.LockoutAttempts {
		t.Fatalf("got %d counted login attempts, want %d", verified, f.cfg.LockoutAttempts)
	}
	f.call(t, 423, "POST", "/auth/login", creds(), "", "")
	if err := f.Release(t.Context(), "USER@example.com", "login"); err != nil {
		t.Fatal(err)
	}
	f.call(t, 200, "POST", "/auth/login", creds(), "", "")
}

func TestVerifyOnlyAndDenylist(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := setup(t, func(c *Config) { c.SigningKey = key; c.Audience = "api, reports" })
	raw, _ := f.register(t)
	verifier, err := NewVerifier(f.cfg.Issuer, "reports", map[string]any{"default": &key.PublicKey}, f.Server)
	if err != nil {
		t.Fatal(err)
	}
	c, err := verifier.Verify(t.Context(), raw)
	if err != nil || c == nil || c.Subject != "1" {
		t.Fatal("verify-only failure", err)
	}
	if err = f.RevokeSession(t.Context(), c.Family); err != nil {
		t.Fatal(err)
	}
	if c, err = verifier.Verify(t.Context(), raw); c != nil || err != nil {
		t.Fatal("revocation ignored", err)
	}
	if _, err = NewVerifier(f.cfg.Issuer, "api", map[string]any{"default": key}, f.Server); err == nil {
		t.Fatal("accepted private key")
	}
}

type failingTokens struct {
	DatabaseRefreshTokens
	fail bool
}

func (r *failingTokens) Persist(ctx context.Context, t models.RefreshToken) error {
	if !db.InTransaction(ctx) {
		return errors.New("missing transaction")
	}
	if r.fail {
		return errors.New("storage failed")
	}
	return r.DatabaseRefreshTokens.Persist(ctx, t)
}

func TestFailedMintRollsBackRotation(t *testing.T) {
	repo := &failingTokens{}
	f := setup(t, func(c *Config) { c.RefreshTokens = repo })
	_, token := f.register(t)
	body := object{"refresh_token": token}
	repo.fail = true
	f.call(t, 500, "POST", "/auth/refresh", body, "", "")
	repo.fail = false
	f.nowAt = f.nowAt.Add(time.Minute)
	f.call(t, 200, "POST", "/auth/refresh", body, "", "")
}
func TestRegistrationCannotReturnExistingAccount(t *testing.T) {
	f := setup(t, nil)
	f.register(t)
	f.cfg.Hooks.RegisterUsing = func(_ context.Context, u *models.User, _ object) error { u.ID = 1; return nil }
	input := creds()
	input["email"] = "different@example.com"
	f.call(t, 500, "POST", "/auth/register", input, "", "")
	var n int
	if err := f.row(t.Context(), "SELECT count(*) FROM lukk_families").Scan(&n); err != nil || n != 1 {
		t.Fatal("unexpected session", err)
	}
}

func TestAdoptStandaloneDatabase(t *testing.T) {
	ctx := t.Context()
	pool, err := Open(filepath.Join(t.TempDir(), "existing.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	ddl, err := os.ReadFile("testdata/standalone-v1.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pool.ExecContext(ctx, string(ddl)); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.ExecContext(ctx, "INSERT INTO lukk_users(email,handle,password) VALUES('u@local',?,?)", secret(), []byte("hash")); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.ExecContext(ctx, "INSERT INTO lukk_families(id,user_id,created,expires,amr) VALUES('family',1,1,100,'pwd')"); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.ExecContext(ctx, "INSERT INTO lukk_credentials(id,user_id,created,credential) VALUES('legacy',1,1,?)", []byte("sealed")); err != nil {
		t.Fatal(err)
	}
	if err = Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	var guard string
	if err = pool.QueryRowContext(ctx, "SELECT guard_name FROM lukk_families WHERE user_id=1").Scan(&guard); err != nil || guard != "api" {
		t.Fatal("migration lost session", err)
	}
	var owner int64
	if err = pool.QueryRowContext(ctx, "SELECT user_id FROM lukk_credentials WHERE id='legacy' AND guard_name IS NULL").Scan(&owner); err != nil || owner != 1 {
		t.Fatal("migration altered unassigned key", err)
	}
	if _, err = pool.ExecContext(ctx, "DELETE FROM lukk_users WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"lukk_credentials", "lukk_families"} {
		var n int
		if err = pool.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table+" WHERE user_id IS NULL").Scan(&n); err != nil || n != 1 {
			t.Fatal("legacy foreign key still cascades", table, n, err)
		}
	}
}
