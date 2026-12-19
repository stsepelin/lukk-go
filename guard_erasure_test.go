//go:build integration

package lukk

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/stsepelin/lukk-go/database/migrations"
	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/db"
)

func TestGuardErasureUpgrade(t *testing.T) {
	t.Parallel()
	d, err := Connect("sqlite::memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	beforeGuardErasure(t, d)
	checkGuardErasureUpgrade(t, d)
}

func beforeGuardErasure(t *testing.T, d *db.DB) {
	t.Helper()
	if _, err := (db.Migrator{DB: d, Migrations: migrations.All()[:11]}).Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// Run on all three engines with live accounts and tokens minted before
// upgrading. A guard may also have been removed from the application config.
func checkGuardErasureUpgrade(t *testing.T, d *db.DB) {
	t.Helper()
	ctx := d.Context(t.Context())
	cfg := testConfig()
	cfg.Guard = "staff"
	cfg.RateMultiplier = 100
	api, err := NewWithDatabase(d, cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Guard, cfg.Audience = "Staff", "mobile"
	mobile, err := NewWithDatabase(d, cfg)
	if err != nil {
		t.Fatal(err)
	}
	in := Registration{Name: "Erasure", Email: "guard-erasure@example.test", Password: "password", PasswordConfirmation: "password"}
	user, err := api.Register(ctx, "client", in)
	if err != nil || user.Pair == nil {
		t.Fatal("registration", err)
	}
	selected := api.verify(user.Pair.AccessToken)
	uid, err := api.resolveSubject(ctx, selected.Subject)
	if err != nil {
		t.Fatal(err)
	}
	other, err := mobile.StartSession(ctx, uid, nil)
	if err != nil {
		t.Fatal(err)
	}
	sibling := mobile.verify(other.AccessToken)
	legacy := DatabasePasskeys{}
	key := models.Passkey{ID: "before-guards", UserID: uid, Created: new(int64(1)), Credential: []byte("sealed")}
	if ok, err := legacy.Store(ctx, key); err != nil || !ok {
		t.Fatal("pre-upgrade credential", err)
	}
	for range 2 {
		if err := MigrateDatabase(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	// Replay the DDL after a hypothetical interruption before the migration
	// version was recorded. This must preserve the owner's live sessions.
	for _, migration := range migrations.All()[11:14] {
		if err := migration.Run(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if k, err := legacy.FindByCredentialID(ctx, key.ID); err != nil || k.UserID != uid || k.Created == nil || *k.Created != 1 {
		t.Fatal("lost pre-upgrade credential", err)
	}
	api.passkeyGuard, mobile.passkeyGuard = api.cfg.Guard, mobile.cfg.Guard
	for _, s := range []*Server{api, mobile} {
		key.ID = "credential-" + s.cfg.Guard
		if ok, err := s.cfg.Passkeys.Store(s.passkeyContext(ctx), key); err != nil || !ok {
			t.Fatal("scoped store", err)
		}
		if ids, err := s.cfg.Passkeys.CredentialIDsFor(s.passkeyContext(ctx), uid); err != nil || len(ids) != 1 || ids[0] != key.ID {
			t.Fatal("guard filter", ids, err)
		}
	}
	if ok, err := api.cfg.Passkeys.Store(api.passkeyContext(ctx), key); err != nil || ok {
		t.Fatal("cross-guard duplicate", err)
	}

	assertLive := func(s *Server, pair TokenPair) {
		t.Helper()
		if p, err := s.ClaimSession(ctx, pair.AccessToken); err != nil || p == nil {
			t.Fatal("lost pre-upgrade access", s.GuardName(), err)
		}
	}
	assertLive(api, *user.Pair)
	assertLive(mobile, other)
	rotated, err := mobile.RotateRefreshToken(ctx, other.RefreshToken)
	if err != nil {
		t.Fatal("lost pre-upgrade refresh", err)
	}

	// A disposal veto rolls back the scoped delete. Only the guard that
	// requested erasure should have revoked the old access token.
	veto := errors.New("stop disposal")
	api.cfg.Hooks.DeleteUserUsing = func(tx context.Context, p Principal) error {
		if ErasureGuard(tx) != "staff" || !db.InTransaction(tx) {
			t.Fatal("missing guard transaction")
		}
		if n, err := db.Table("lukk_families").WhereEq("user_id", uid).Count(tx); err != nil || n != 1 {
			t.Fatal("expected sibling only before disposal", n, err)
		}
		return veto
	}
	if err := api.DeleteAccount(ctx, selected.Subject); !errors.Is(err, veto) {
		t.Fatal("veto", err)
	}
	if p, err := api.ClaimSession(ctx, user.Pair.AccessToken); err != nil || p != nil {
		t.Fatal("veto restored erased guard bearer", err)
	}
	if rows, err := api.RefreshTokensForSubject(ctx, selected.Subject); err != nil || len(rows) != 1 || rows[0].Revoked == nil {
		t.Fatal("lost revoked history", err)
	}
	assertLive(mobile, rotated)
	if keys, err := legacy.CredentialIDsFor(ctx, uid); err != nil || len(keys) != 3 {
		t.Fatal("veto lost passkeys", keys, err)
	}
	api.cfg.Hooks.DeleteUserUsing = nil
	if err := api.DeleteAccount(ctx, selected.Subject); err != nil {
		t.Fatal(err)
	}
	if n, err := db.Table("lukk_families").WhereEq("id", selected.Family).Count(ctx); err != nil || n != 0 {
		t.Fatal("initiating guard history survived", n, err)
	}
	if n, err := db.Table("lukk_families").WhereEq("id", sibling.Family).WhereNull("user_id").WhereEq("guard_name", "Staff").Count(ctx); err != nil || n != 1 {
		t.Fatal("missing detached history", n, err)
	}
	tokens := func(fid string, want int) {
		t.Helper()
		if n, err := db.Table("lukk_tokens").WhereEq("family", fid).Count(ctx); err != nil || n != want {
			t.Fatal("unexpected token history", n, err)
		}
	}
	tokens(selected.Family, 0)
	tokens(sibling.Family, 2)
	if n, err := mobile.cfg.RefreshTokens.CountLive(ctx, sibling.Family); n != 0 || err != nil {
		t.Fatal("detached family still live", n, err)
	}
	if denied, err := mobile.Revoked(ctx, sibling.ID, sibling.Family); !denied || err != nil {
		t.Fatal("verifier accepted detached bearer", err)
	}
	// Reusing the deleted account ID must not reattach even unexpired
	// siblings. A NULL owner must not surface a scan error as HTTP 500.
	f := serveFixture(t, mobile)
	refuse := func() {
		t.Helper()
		f.call(t, 401, "GET", "/user", nil, rotated.AccessToken, "")
		f.call(t, 401, "POST", "/auth/refresh", object{"refresh_token": rotated.RefreshToken}, "", "")
	}
	refuse()
	if _, err := db.Exec(ctx, "INSERT INTO lukk_users(id,email,password,handle) VALUES(?,?,?,?)", uid, in.Email, []byte("unused"), secret()); err != nil {
		t.Fatal(err)
	}
	refuse()
	if _, err := db.Exec(ctx, "DELETE FROM lukk_users WHERE id=?", uid); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "UPDATE lukk_families SET expires=? WHERE id=?", mobile.now().Unix()-1, sibling.Family); err != nil {
		t.Fatal(err)
	}
	if err := mobile.Prune(ctx, 30); err != nil {
		t.Fatal(err)
	}
	tokens(sibling.Family, 0)
	if n, err := db.Table("lukk_credentials").WhereEq("id", "before-guards").WhereNull("guard_name").WhereNull("user_id").Count(ctx); err != nil || n != 1 {
		t.Fatal("lost ambiguous credential", err)
	}
	if n, err := db.Table("lukk_credentials").WhereIn("id", []string{"credential-staff", "credential-Staff"}).Count(ctx); err != nil || n != 0 {
		t.Fatal("surviving guard credential", n, err)
	}
	if err := legacy.PruneOrphaned(ctx); err != nil {
		t.Fatal(err)
	}
	if n, err := db.Table("lukk_families").WhereEq("id", sibling.Family).Count(ctx); err != nil || n != 0 {
		t.Fatal("expired detached family survived", err)
	}
}

func TestErasureGuardCounters(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { c.Guard = "staff" })
	f.register(t)
	ctx := f.db.Context(t.Context())
	if ErasureGuard(ctx) != "api" {
		t.Fatal("unexpected direct-call guard")
	}
	store := f.cfg.Lockouts
	now := f.nowAt.Unix()
	for _, guard := range []string{"staff", "Staff", "api"} {
		for _, purpose := range []string{"login", "confirm", "two_factor", "legacy"} {
			key := LockoutSubject{Guard: guard, UserID: 1, Purpose: guardPurpose(guard, purpose)}
			if err := store.RecordFailure(ctx, key, models.Lockout{Attempts: 1, FirstFailed: &now, LastFailed: now}); err != nil {
				t.Fatal(err)
			}
		}
	}
	data, err := f.ExportAccount(ctx, "1")
	if err != nil || len(data["lockouts"].([]object)) != 4 {
		t.Fatal("missing or foreign lockouts", err)
	}
	f.cfg.Hooks.DeleteUserUsing = func(ctx context.Context, p Principal) error {
		for _, guard := range []string{"staff", "Staff", "api"} {
			_, err := store.Find(ctx, LockoutSubject{Guard: guard, UserID: 1, Purpose: guardPurpose(guard, "login")})
			if guard == "staff" && !errors.Is(err, sql.ErrNoRows) || guard != "staff" && err != nil {
				t.Fatal("guard counter deletion", guard, err)
			}
		}
		return nil
	}
	if err := f.DeleteAccount(ctx, "1"); err != nil {
		t.Fatal(err)
	}
	if n, err := db.Table("lukk_lockouts").WhereEq("user_id", 1).Count(ctx); err != nil || n != 8 {
		t.Fatal("other guards changed", n, err)
	}
}
