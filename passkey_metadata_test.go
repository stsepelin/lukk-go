//go:build integration

package lukk

import (
	"encoding/json"
	"testing"

	"github.com/stsepelin/lukk-go/database/migrations"
	"go.laravel.com/db"
)

func TestPasskeyMetadataPrivacy(t *testing.T) {
	t.Parallel()
	f := setup(t, keyConfig)
	f.register(t)
	ctx := f.db.Context(t.Context())
	if _, err := db.Exec(ctx, "INSERT INTO lukk_credentials(id,user_id,credential,aaguid) VALUES('raw',1,?,?)", []byte("public key"), "private-model"); err != nil {
		t.Fatal(err)
	}
	row, err := f.cfg.Passkeys.FindByCredentialID(ctx, "raw")
	if err != nil || row.Created != nil || row.LastUsed != nil {
		t.Fatal("missing timestamp interpreted as an instant", err)
	}
	raw, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	var result object
	if err = json.Unmarshal(raw, &result); err != nil || result["credential_id"] != "raw" {
		t.Fatal("missing credential id", err)
	}
	for _, field := range []string{"credential", "Credential", "public_key", "aaguid", "AAGUID"} {
		if _, ok := result[field]; ok {
			t.Fatalf("serialized private field %s", field)
		}
	}
	check := func(created any) {
		t.Helper()
		data, err := f.ExportAccount(ctx, "1")
		if err != nil {
			t.Fatal(err)
		}
		key := data["passkeys"].([]object)[0]
		modelID, _ := key["aaguid"].(*string)
		if key["created_at"] != created || key["last_used_at"] != nil || modelID == nil || *modelID != "private-model" {
			t.Fatal("incorrect passkey metadata", key)
		}
	}
	check(nil)
	if _, err = db.Exec(ctx, "UPDATE lukk_credentials SET created=0 WHERE id='raw'"); err != nil {
		t.Fatal(err)
	}
	check("1970-01-01T00:00:00+00:00")
}

func TestPasskeyCreationTimeUpgrade(t *testing.T) {
	t.Parallel()
	d, err := Connect("sqlite::memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := d.Context(t.Context())
	if _, err := (db.Migrator{DB: d, Migrations: migrations.All()[:13]}).Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "INSERT INTO lukk_credentials(id,guard_name,credential,created) VALUES('existing','staff',?,0)", []byte("key")); err != nil {
		t.Fatal(err)
	}
	if err := MigrateDatabase(ctx, d); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "INSERT INTO lukk_credentials(id,guard_name,credential) VALUES('undated','staff',?)", []byte("other")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id      string
		missing bool
	}{{"existing", false}, {"undated", true}} {
		var created *int64
		if err := d.QueryRowContext(ctx, "SELECT created FROM lukk_credentials WHERE id=? AND guard_name='staff'", tc.id).Scan(&created); err != nil {
			t.Fatal(err)
		}
		if (created == nil) != tc.missing || created != nil && *created != 0 {
			t.Errorf("%s: wrong creation time", tc.id)
		}
	}
}
