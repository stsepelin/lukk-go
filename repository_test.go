//go:build integration

package lukk

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/db"
)

func TestPasskeyStorage(t *testing.T) {
	f := setup(t, nil)
	f.register(t)
	checkPasskeyStorage(t, f)
}

// The same compare-and-swap and duplicate tests run against each real engine.
func checkPasskeyStorage(t *testing.T, f *fixture) {
	t.Helper()
	ctx := f.db.Context(t.Context())
	repo := f.cfg.Passkeys
	name := "Device"
	key := models.Passkey{AAGUID: new("00000000-0000-0000-0000-000000000000"), Transports: models.PasskeyTransports{"internal", "usb"}, ID: "testkey", UserID: 1, Name: &name, Created: new(int64(1)), Credential: []byte("original")}
	if ok, err := repo.Store(ctx, key); err != nil || !ok {
		t.Fatal("store", err)
	}
	if ok, err := repo.Store(ctx, key); err != nil || ok {
		t.Fatal("accepted duplicate", err)
	}
	if rows, err := repo.SummariesForUser(ctx, 1); err != nil || len(rows) != 1 || rows[0].Credential != nil || rows[0].UserID != 1 || *rows[0].Name != name || rows[0].AAGUID == nil || *rows[0].AAGUID != *key.AAGUID || !slices.Equal(rows[0].Transports, key.Transports) {
		t.Fatal("invalid passkey summary", err)
	}
	if ids, err := repo.CredentialIDsFor(ctx, 1); err != nil || len(ids) != 1 || ids[0] != key.ID {
		t.Fatal("missing credential", err)
	}
	if removed, err := repo.Delete(ctx, 2, key.ID); err != nil || removed {
		t.Fatal("removed another user's key", err)
	}
	var wg sync.WaitGroup
	wins := make(chan bool, 6)
	for i := range 6 {
		wg.Go(func() {
			updated, err := repo.UpdateCredential(ctx, 1, key.ID, key.Credential, []byte{byte(i + 1)}, 10)
			if err != nil {
				t.Error(err)
			}
			wins <- updated
		})
	}
	wg.Wait()
	close(wins)
	count := 0
	for ok := range wins {
		if ok {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("%d concurrent assertions won", count)
	}
	current, err := repo.FindByCredentialID(ctx, key.ID)
	if err != nil || current.LastUsed == nil || *current.LastUsed != 10 || len(current.Credential) != 1 {
		t.Fatal("unexpected credential", err)
	}
	if ok, err := repo.Delete(ctx, 1, key.ID); err != nil || !ok {
		t.Fatal("delete", err)
	}
	if ok, err := repo.UpdateCredential(ctx, 1, key.ID, current.Credential, []byte("stale"), 11); err != nil || ok {
		t.Fatal("updated a deleted key", err)
	}
	if _, err := repo.FindByCredentialID(ctx, key.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("deleted key found", err)
	}
}

type unavailableLockouts struct{ DatabaseLockouts }

func (unavailableLockouts) Prune(context.Context, int64) error {
	return errors.New("test lockout store failure")
}

type refusingSessions struct{ DatabaseRefreshTokens }

func (r refusingSessions) DeleteForUser(ctx context.Context, id int64) error {
	if err := r.DatabaseRefreshTokens.DeleteForUser(ctx, id); err != nil {
		return err
	}
	return errors.New("test erasure failure")
}

func TestStoreFailuresRollback(t *testing.T) {
	f := setup(t, func(c *Config) {
		c.LockoutAttempts = 3
		c.LoginTimebox = time.Millisecond
		c.RefreshTokens = refusingSessions{}
		c.Lockouts = unavailableLockouts{}
	})
	ctx := f.db.Context(t.Context())
	a, token := f.register(t)
	proof := f.call(t, 200, "POST", "/auth/confirm-password", creds(), a, "")["confirmation_token"].(string)
	bad := creds()
	bad["password"] = "wrong"
	f.call(t, 422, "POST", "/auth/login", bad, "", "")
	if ok, err := f.cfg.Passkeys.Store(ctx, models.Passkey{ID: "example", UserID: 1, Credential: []byte("opaque")}); err != nil || !ok {
		t.Fatal(err)
	}
	f.call(t, 500, "DELETE", "/auth/account", nil, a, proof)
	f.call(t, 401, "GET", "/user", nil, a, "")
	f.call(t, 401, "POST", "/auth/refresh", object{"refresh_token": token}, "", "")
	if _, err := f.cfg.Passkeys.FindByCredentialID(ctx, "example"); err != nil {
		t.Fatal("lost passkey", err)
	}
	lock, err := f.cfg.Lockouts.Find(ctx, LockoutSubject{UserID: 1, Purpose: "login"})
	if err != nil || lock.Attempts != 1 {
		t.Fatal("lost account lockout", err)
	}
	if _, err := f.cfg.Lockouts.Find(ctx, LockoutSubject{IdentifierDigest: f.bucket("identifier:user@example.com")}); err != nil {
		t.Fatal("lost identifier lockout", err)
	}
	f.nowAt = f.nowAt.Add(365 * 24 * time.Hour)
	if err = f.Prune(ctx, 30); err == nil {
		t.Fatal("ignored prune failure")
	}
	if _, _, err = f.cfg.RefreshTokens.FindByHash(ctx, "api", f.bucket(token)); err != nil {
		t.Fatal("partial prune", err)
	}
	f.cfg.Lockouts = DatabaseLockouts{}
	if err = f.Prune(ctx, 30); err != nil {
		t.Fatal(err)
	}
	if _, _, err = f.cfg.RefreshTokens.FindByHash(ctx, "api", f.bucket(token)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("expired family survived", err)
	}
}

// A virtual record makes a bypass visible without inspecting SQL strings.
type virtualKeys struct{ DatabasePasskeys }

func (virtualKeys) SummariesForUser(ctx context.Context, uid int64) ([]models.Passkey, error) {
	if !db.InTransaction(ctx) {
		return nil, errors.New("missing transaction")
	}
	return []models.Passkey{{ID: "virtual", UserID: uid, Credential: []byte("must not be serialized")}}, nil
}

type virtualLocks struct{ DatabaseLockouts }

func (virtualLocks) Find(context.Context, LockoutSubject) (models.Lockout, error) {
	at := int64(1)
	return models.Lockout{Locked: &at}, nil
}

type hiddenTokens struct{ DatabaseRefreshTokens }

func (hiddenTokens) FindByHash(context.Context, string, []byte) (models.Family, models.RefreshToken, error) {
	return models.Family{}, models.RefreshToken{}, sql.ErrNoRows
}

func TestConfiguredStoresOwnLookups(t *testing.T) {
	hooks := 0
	f := setup(t, func(c *Config) {
		c.RPID = "localhost"
		c.Origins = []string{"https://localhost"}
		c.LoginTimebox = time.Millisecond
		c.LockoutAttempts = 1
		c.Passkeys = virtualKeys{}
		c.Lockouts = virtualLocks{}
		c.RefreshTokens = hiddenTokens{}
		c.Hooks.TokenClaimsUsing = func(context.Context, TokenContext) (map[string]any, error) { hooks++; return nil, nil }
	})
	access, token := f.register(t)
	f.call(t, 423, "POST", "/auth/login", creds(), "", "")
	result := f.call(t, 200, "GET", "/auth/passkeys", nil, access, "")
	key := result["passkeys"].([]any)[0].(object)
	if key["id"] != "virtual" || len(key) != 3 {
		t.Fatal("unexpected passkey response")
	}
	exported, err := f.ExportAccount(t.Context(), "1")
	if err != nil {
		t.Fatal(err)
	}
	summaries := exported["passkeys"].([]object)
	if len(summaries) != 1 || summaries[0]["credential_id"] != "virtual" || len(summaries[0]) != 6 || summaries[0]["credential"] != nil {
		t.Fatal("export bypassed the summary repository")
	}
	body := object{"refresh_token": token}
	f.call(t, 401, "POST", "/auth/refresh", body, "", "")
	if hooks != 1 {
		t.Fatal("refresh preflight bypassed replacement store")
	}
	f.call(t, 204, "POST", "/auth/logout", body, "", "")
	f.call(t, 200, "GET", "/user", nil, access, "")
}

type lossyGrants struct{ DatabaseRefreshTokens }

func (r lossyGrants) CreateFamily(ctx context.Context, family models.Family) error {
	if family.Scope != nil {
		if *family.Scope == "" {
			family.Scope = nil
		} else {
			*family.Scope = "*"
		}
	}
	return r.DatabaseRefreshTokens.CreateFamily(ctx, family)
}

func TestPinnedGrantRequiresDurableStorage(t *testing.T) {
	f := setup(t, func(c *Config) { c.RefreshTokens = lossyGrants{} })
	f.register(t)
	for _, grants := range [][]string{{}, {"orders.read"}} {
		pair, err := f.StartSession(t.Context(), 1, grants)
		if err == nil || pair != (TokenPair{}) {
			t.Fatal("issued a session after the repository lost the restriction")
		}
	}
	var count int
	if err := f.row(t.Context(), "SELECT count(*) FROM lukk_families").Scan(&count); err != nil || count != 1 {
		t.Fatal("session creation was not rolled back", count, err)
	}
}

func TestGuardLockPruning(t *testing.T) {
	f := setup(t, nil)
	f.register(t)
	checkGuardLockPruning(t, f)
}

func checkGuardLockPruning(t *testing.T, f *fixture) {
	t.Helper()
	ctx := f.db.Context(t.Context())
	store := f.cfg.Lockouts
	then := f.now().Unix() - 60
	key := func(guard string) LockoutSubject {
		return LockoutSubject{Guard: guard, UserID: 1, Purpose: guardPurpose(guard, "confirm")}
	}
	for _, guard := range []string{"staff", "Staff"} {
		if err := store.RecordFailure(ctx, key(guard), models.Lockout{Attempts: 1, FirstFailed: &then, LastFailed: then, Locked: &then}); err != nil {
			t.Fatal(err)
		}
	}
	cfg := f.cfg
	cfg.Guard, cfg.ReleaseAfter = "staff", 30
	s, err := NewWithDatabase(f.db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.now = f.now
	report, err := s.PruneWithReport(ctx, 30)
	if err != nil || report.Lockouts != 1 {
		t.Fatal("wrong number of expired locks", report, err)
	}
	if _, err := store.Find(ctx, key("staff")); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("expired lock survived", err)
	}
	if _, err := store.Find(ctx, key("Staff")); err != nil {
		t.Fatal("removed another guard's lock", err)
	}
}
