//go:build integration

package lukk

import (
	"database/sql"
	"encoding/base64"
	"errors"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
)

func TestInstalledPasskeyGuards(t *testing.T) {
	primary := testConfig()
	keyConfig(&primary)
	type customKeys struct{ DatabasePasskeys }
	shared := &customKeys{}
	primary.Passkeys = shared
	other := primary
	other.Passkeys = &DatabasePasskeys{}
	other.Path, other.Guard, other.Audience = "admin/auth", "admin", "staff"
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	client := laraveltest.New(t, laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: primary, Guards: []Config{other}}}}, laraveltest.RefreshDatabase)
	ctx := client.Context()
	api := From(ctx)
	admin, err := Guard(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if PasskeyGuard(ctx) != "" {
		t.Fatal("guard escaped repository call")
	}
	a := client.PostJSON("/auth/register", creds()).AssertOK().JSON[TokenPair]()
	_, err = admin.StartSession(ctx, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := selectRecord[string](ctx, "SELECT handle FROM lukk_users WHERE id=1")
	if err != nil {
		t.Fatal(err)
	}
	first := authenticatorFor(t, []byte(handle), "admin-key")
	second := authenticatorFor(t, []byte(handle), "api-key")
	enroll := func(s *Server, p TokenPair, key *testAuthenticator) error {
		t.Helper()
		proof, err := s.ConfirmPassword(ctx, "client", p.AccessToken, "password")
		if err != nil {
			t.Fatal(err)
		}
		opts, err := s.StartPasskeyRegistration(ctx, p.AccessToken, proof)
		if err != nil || len(opts.Excluded) != 0 {
			t.Fatal("cross-guard exclusion", err)
		}
		return s.FinishPasskeyRegistration(ctx, p.AccessToken, proof, "key", key.wire(t, opts.Challenge, true))
	}
	if err := enroll(api, a, first); err != nil {
		t.Fatal(err)
	}
	// Extras expose only session routes. Model a credential provisioned
	// when admin was the primary guard without enabling new routes.
	if _, err := db.Exec(ctx, "UPDATE lukk_credentials SET guard_name='admin' WHERE guard_name='api'"); err != nil {
		t.Fatal(err)
	}
	requireRefusal(t, enroll(api, a, first), 422, "credential")
	if err := enroll(api, a, second); err != nil {
		t.Fatal(err)
	}
	assertLogin := func(s *Server, key *testAuthenticator) error {
		t.Helper()
		opts, err := s.StartPasskeyLogin(ctx, "client")
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.FinishPasskeyLogin(ctx, "client", PasskeyAssertion{CeremonyID: opts.CeremonyID, Credential: key.wire(t, opts.Options.Challenge, false)})
		return err
	}
	requireRefusal(t, assertLogin(api, first), 422, "credential")
	if err := assertLogin(api, second); err != nil {
		t.Fatal(err)
	}
	opts, err := api.StartPasskeyConfirmation(ctx, "client", a.AccessToken)
	if err != nil || len(opts.Options.Allowed) != 1 || string(opts.Options.Allowed[0].CredentialID) != string(second.id) {
		t.Fatal("confirmation included a sibling credential", err)
	}
	_, err = api.FinishPasskeyConfirmation(ctx, "client", a.AccessToken, PasskeyAssertion{CeremonyID: opts.CeremonyID, Credential: first.wire(t, opts.Options.Challenge, false)})
	requireRefusal(t, err, 422, "credential")
	for _, tc := range []struct {
		s            *Server
		own, foreign *testAuthenticator
	}{{api, second, first}, {admin, first, second}} {
		data, err := tc.s.ExportAccount(ctx, "1")
		if err != nil {
			t.Fatal(err)
		}
		if keys := data["passkeys"].([]object); len(keys) != 1 || keys[0]["credential_id"] != base64.RawURLEncoding.EncodeToString(tc.own.id) {
			t.Fatal("cross-guard export", keys)
		}
		id := base64.RawURLEncoding.EncodeToString(tc.foreign.id)
		scoped := tc.s.passkeyContext(ctx)
		if ok, err := tc.s.cfg.Passkeys.Delete(scoped, 1, id); err != nil || ok {
			t.Fatal("cross-guard delete", err)
		}
		row, err := shared.FindByCredentialID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := tc.s.cfg.Passkeys.UpdateCredential(scoped, 1, id, row.Credential, []byte("corrupt"), 0); err != nil || ok {
			t.Fatal("cross-guard write", err)
		}
	}
	if err := api.DeleteAccount(ctx, "1"); err != nil {
		t.Fatal(err)
	}
	if n, err := db.Table("lukk_credentials").Count(ctx); err != nil || n != 1 {
		t.Fatal("unexpected survivors", n, err)
	}
	id := base64.RawURLEncoding.EncodeToString(first.id)
	if n, err := db.Table("lukk_credentials").WhereEq("id", id).WhereEq("guard_name", "admin").WhereNull("user_id").Count(ctx); err != nil || n != 1 {
		t.Fatal("sibling key not detached", err)
	}
	if _, err := admin.cfg.Passkeys.FindByCredentialID(ctx, id); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("detached credential returned", err)
	}
	requireRefusal(t, assertLogin(api, first), 422, "credential")
	if report, err := api.PruneWithReport(ctx, 1); err != nil || report.Passkeys != -1 {
		t.Fatal("pruned other guard", report, err)
	}
	if report, err := admin.PruneWithReport(ctx, 1); err != nil || report.Passkeys != 1 {
		t.Fatal("orphaned key remains", report, err)
	}
}
