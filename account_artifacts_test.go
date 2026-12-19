//go:build integration

package lukk

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/db"
)

func TestAccountArtifactSchemas(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	checkAccountArtifactSchemas(t, f.db)
}

// Simulate an installation with no passkey migration, then publish the
// table while the same server is running. The check must follow the store.
func checkAccountArtifactSchemas(t *testing.T, d *db.DB) {
	t.Helper()
	ctx := d.Context(t.Context())
	cfg := testConfig()
	cfg.RateMultiplier = 100
	cfg.PasswordReset, cfg.RevokePasskeysOnReset = true, true
	cfg.ResetURL = "https://example.test/reset"
	var reset string
	cfg.Notify = func(_ context.Context, _, _, link string) error {
		u, err := url.Parse(link)
		if err == nil {
			reset = u.Query().Get("token")
		}
		return err
	}
	s, err := NewWithDatabase(d, cfg)
	if err != nil {
		t.Fatal(err)
	}
	exec := func(query string) {
		t.Helper()
		if _, err := db.Exec(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	register := func(email string) string {
		t.Helper()
		result, err := s.Register(ctx, "artifact", Registration{Name: "Artifact", Email: email, Password: "password", PasswordConfirmation: "password"})
		if err != nil || result.Pair == nil {
			t.Fatal("registration", err)
		}
		return s.verify(result.Pair.AccessToken).Subject
	}
	first, second := register("first-artifact@example.test"), register("second-artifact@example.test")
	func() {
		exec("ALTER TABLE lukk_credentials RENAME TO unpublished_credentials")
		defer exec("ALTER TABLE unpublished_credentials RENAME TO lukk_credentials")
		data, err := s.ExportAccount(ctx, first)
		if err != nil || len(data["passkeys"].([]object)) != 0 {
			t.Fatal("unpublished passkeys blocked export", err)
		}
		if err = s.SendResetLink(ctx, "artifact", "first-artifact@example.test"); err != nil || reset == "" {
			t.Fatal("missing reset link", err)
		}
		if err = s.ResetPassword(ctx, "artifact", PasswordReset{"first-artifact@example.test", reset, "replacement", "replacement"}); err != nil {
			t.Fatal("unpublished passkeys blocked reset", err)
		}
		if err = s.DeleteAccount(ctx, first); err != nil {
			t.Fatal("unpublished passkeys blocked deletion", err)
		}
	}()
	uid, err := strconv.ParseInt(second, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	key := models.Passkey{ID: "artifact-key", UserID: uid, Created: new(int64(1)), Credential: []byte("secret-key")}
	if ok, err := s.cfg.Passkeys.Store(ctx, key); err != nil || !ok {
		t.Fatal("store key", err)
	}
	data, err := s.ExportAccount(ctx, second)
	if err != nil || len(data["passkeys"].([]object)) != 1 || data["passkeys"].([]object)[0]["credential_id"] != key.ID {
		t.Fatal("missed newly published passkey", err)
	}
	if err = s.DeleteAccount(ctx, second); err != nil {
		t.Fatal(err)
	}
	if _, err = s.cfg.Passkeys.FindByCredentialID(ctx, key.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("key retained after erasure", err)
	}
}

func TestResetExportRetainsOnlyRequestTime(t *testing.T) {
	t.Parallel()
	var token string
	f := setup(t, func(c *Config) {
		c.PasswordReset = true
		c.ResetURL = c.Issuer + "/reset"
		c.ResetTTL = 90
		c.ResetTimebox = time.Millisecond
		c.Notify = func(_ context.Context, _, _, link string) error {
			u, err := url.Parse(link)
			if err == nil {
				token = u.Query().Get("token")
			}
			return err
		}
	})
	f.register(t)
	ctx := t.Context()
	const email = "user@example.com"
	if err := f.SendResetLink(ctx, "client", email); err != nil || token == "" {
		t.Fatal("missing link", err)
	}
	requested := f.nowAt.Unix()
	f.nowAt = f.nowAt.Add(91 * time.Second)
	requireRefusal(t, f.ResetPassword(ctx, "client", PasswordReset{email, token, "replacement", "replacement"}), 422, "email")
	f.cfg.PasswordReset = false
	data, err := f.ExportAccount(ctx, "1")
	if err != nil {
		t.Fatal(err)
	}
	record, ok := data["password_reset"].(object)
	raw, err := json.Marshal(data)
	if err != nil || !ok || len(record) != 1 || record["requested_at"] != iso(&requested) || strings.Contains(string(raw), token) {
		t.Fatal("expected only the retained reset timestamp", err)
	}
	if err = f.Prune(ctx, 30); err != nil {
		t.Fatal(err)
	}
	if data, err = f.ExportAccount(ctx, "1"); err != nil || data["password_reset"] != nil {
		t.Fatal("pruned request remained visible", err)
	}
	if _, err = db.Exec(f.db.Context(ctx), "ALTER TABLE lukk_challenges RENAME TO missing_challenges"); err != nil {
		t.Fatal(err)
	}
	if data, err = f.ExportAccount(ctx, "1"); err != nil || data["password_reset"] != nil {
		t.Fatal("unpublished reset store blocked export", err)
	}
}

// A replacement passkey store need not use the package's tables. Only
// successful deletes should be announced after a password reset.
type accountKeys struct {
	DatabasePasskeys
	foreign bool
	erased  bool
}

func (k *accountKeys) SummariesForUser(_ context.Context, uid int64) ([]models.Passkey, error) {
	if k.foreign {
		uid++
	}
	return []models.Passkey{{ID: "virtual", UserID: uid, Credential: []byte("secret-key")}, {ID: "already-deleted", UserID: uid}}, nil
}
func (*accountKeys) CredentialIDsFor(context.Context, int64) ([]string, error) {
	return nil, errors.New("reset bypassed summaries")
}
func (*accountKeys) Delete(ctx context.Context, uid int64, id string) (bool, error) {
	if uid != 1 || !db.InTransaction(ctx) {
		return false, errors.New("incorrect account or transaction")
	}
	return id == "virtual", nil
}
func (k *accountKeys) DeleteForUser(ctx context.Context, uid int64) error {
	k.erased = uid == 1 && db.InTransaction(ctx)
	return nil
}

func TestAccountUsesConfiguredPasskeysWithoutTable(t *testing.T) {
	t.Parallel()
	keys := &accountKeys{}
	var token string
	var removed []string
	f := setup(t, func(c *Config) {
		c.PasswordReset, c.RevokePasskeysOnReset = true, true
		c.ResetTimebox = time.Millisecond
		c.ResetURL = c.Issuer + "/reset"
		c.Passkeys = keys
		c.Notify = func(_ context.Context, _, _, link string) error {
			u, err := url.Parse(link)
			if err == nil {
				token = u.Query().Get("token")
			}
			return err
		}
		c.Hooks.OnEvent = func(ctx context.Context, e Event) {
			if e.Kind == PasskeyDeleted {
				if db.InTransaction(ctx) {
					t.Fatal("premature deletion event")
				}
				removed = append(removed, e.CredentialID)
			}
		}
	})
	f.register(t)
	ctx := t.Context()
	if _, err := db.Exec(f.db.Context(ctx), "DROP TABLE lukk_credentials"); err != nil {
		t.Fatal(err)
	}
	const email = "user@example.com"
	if err := f.SendResetLink(ctx, "client", email); err != nil || token == "" {
		t.Fatal("missing link", err)
	}
	data, err := f.ExportAccount(ctx, "1")
	if err != nil || len(data["passkeys"].([]object)) != 2 {
		t.Fatal("custom passkeys missing", err)
	}
	raw, err := json.Marshal(data)
	if err != nil || strings.Contains(string(raw), "secret-key") {
		t.Fatal("export leaked credential")
	}
	in := PasswordReset{email, token, "replacement", "replacement"}
	keys.foreign = true
	if err = f.ResetPassword(ctx, "client", in); err == nil || len(removed) != 0 {
		t.Fatal("accepted foreign credential")
	}
	keys.foreign = false
	if err = f.ResetPassword(ctx, "client", in); err != nil || !slices.Equal(removed, []string{"virtual"}) {
		t.Fatal("reset failed to remove exactly one key", err, removed)
	}
	if err = f.DeleteAccount(ctx, "1"); err != nil || !keys.erased {
		t.Fatal("custom passkeys skipped on erasure", err)
	}
}
