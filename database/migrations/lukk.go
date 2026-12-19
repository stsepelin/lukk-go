// Package migrations defines the schema shared by standalone and installed Lukk.
package migrations

import (
	"context"

	"go.laravel.com/db"
)

func All() []db.Migration {
	return []db.Migration{{Name: "2026_12_17_000001_create_lukk_tables", Run: create},
		{Name: "2026_12_17_000002_scope_lukk_sessions", Run: guards},
		{Name: "2026_12_17_000003_lukk_identifier_locks", Run: identifierLocks},
		{Name: "2026_12_17_000004_identifier_first_failure", Run: identifierFirstFailure},
		{Name: "2026_12_17_000005_lukk_subjects", Run: subjects},
		{Name: "2026_12_18_000006_link_host_accounts", Run: hostAccounts},
		{Name: "2026_12_18_000007_passkey_metadata", Run: passkeyMetadata},
		{Name: "2026_12_18_000008_scope_lukk_lockouts", Run: scopeLockouts},
		{Name: "2026_12_18_000009_external_challenge_binding", Run: externalChallengeBinding},
		{Name: "2026_12_18_000010_session_issuance", Run: sessionIssuance},
		{Name: "2026_12_18_000011_refresh_token_created", Run: refreshTokenCreated},
		{Name: "2026_12_18_000012_scope_lukk_erasure", Run: scopeErasure},
		{Name: "2026_12_18_000013_scope_lukk_passkeys", Run: scopePasskeys},
		{Name: "2026_12_18_000014_nullable_lukk_passkey_created", Run: passkeyCreated}}
}

// Only the erasing guard deletes its session history. If the underlying
// account is also deleted, detach any sibling families. An unowned family
// can never authenticate, even if a future account reuses the same ID.
func scopeErasure(ctx context.Context) error {
	return detachOwner(ctx, "lukk_families")
}

// Existing credentials have no trustworthy guard attribution. Preserve them
// for single-guard installations and leave them unassigned in multi-guard apps.
func scopePasskeys(ctx context.Context) error {
	d := db.From(ctx)
	schema := d.Schema()
	if ok, err := schema.HasColumn(ctx, "lukk_credentials", "guard_name"); err != nil {
		return err
	} else if !ok {
		if err = schema.Alter(ctx, "lukk_credentials", func(t *db.Blueprint) {
			c := t.String("guard_name").Length(48).Nullable()
			if d.Dialect() == db.MySQL || d.Dialect() == db.MariaDB {
				c.Charset("ascii").Collation("ascii_bin")
			}
		}); err != nil {
			return err
		}
	}
	return detachOwner(ctx, "lukk_credentials")
}

// Keep this independent of the owner constraint. An installation may
// already have scoped credentials with a required creation timestamp.
func passkeyCreated(ctx context.Context) error {
	return db.From(ctx).Schema().Alter(ctx, "lukk_credentials", func(t *db.Blueprint) {
		t.BigInteger("created").Nullable().Change()
	})
}

func detachOwner(ctx context.Context, table string) error {
	d := db.From(ctx)
	schema := d.Schema()
	var constraint string
	if d.Dialect() == db.SQLite {
		// SQLite does not expose constraint names via foreign_key_list.
		// Standalone v1 declared the reference inline and has a column
		// comment the generic SQLite schema rebuilder cannot parse.
		// Only v1 references the implicit primary key, leaving "to" null.
		var action string
		var legacy bool
		const sql = `SELECT lower(on_delete),"to" IS NULL FROM pragma_foreign_key_list(?)
            WHERE "from"='user_id' AND "table"='lukk_users'`
		err := d.QueryRowContext(ctx, sql, table).Scan(&action, &legacy)
		if err != nil || action == "set null" {
			return err
		}
		if !legacy {
			constraint = table + "_user_id_foreign"
		} else if table == "lukk_families" {
			return scopeStandaloneErasure(ctx)
		}
	} else {
		keys, err := schema.ForeignKeys(ctx, table)
		if err != nil {
			return err
		}
		for _, k := range keys {
			if len(k.Columns) == 1 && k.Columns[0] == "user_id" {
				if k.OnDelete == "set null" {
					return nil
				}
				constraint = k.Name
			}
		}
	}
	// A previous MySQL migration attempt may have committed the drop.
	return schema.Alter(ctx, table, func(t *db.Blueprint) {
		if constraint != "" {
			t.DropForeign(constraint)
		}
		t.ForeignID("user_id").Nullable().Change().References("lukk_users", "id").NullOnDelete()
	})
}

// Replace only v1's inline reference, preserving existing tokens, family
// history, indexes and other columns inside the SQLite migration transaction.
func scopeStandaloneErasure(ctx context.Context) error {
	for _, stmt := range []string{
		"ALTER TABLE lukk_families ADD COLUMN owner_id INTEGER REFERENCES lukk_users(id) ON DELETE SET NULL",
		"UPDATE lukk_families SET owner_id=user_id",
		"DROP INDEX IF EXISTS lukk_families_by_user",
		"DROP INDEX IF EXISTS lukk_families_guard_name_user_id_index",
		"ALTER TABLE lukk_families DROP COLUMN user_id",
		"ALTER TABLE lukk_families RENAME COLUMN owner_id TO user_id",
		"CREATE INDEX lukk_families_by_user ON lukk_families(user_id)",
		"CREATE INDEX lukk_families_guard_name_user_id_index ON lukk_families(guard_name,user_id)",
	} {
		if _, err := db.Exec(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

// Older rows predate per-token creation times. Leave unknown times null
// rather than assigning the family's login time to later rotations.
func refreshTokenCreated(ctx context.Context) error {
	schema := db.From(ctx).Schema()
	if exists, err := schema.HasColumn(ctx, "lukk_tokens", "created"); err != nil || exists {
		return err
	}
	return schema.Alter(ctx, "lukk_tokens", func(t *db.Blueprint) {
		t.BigInteger("created").Nullable()
	})
}

// Deliberately no foreign key to a user or family. Origin must survive
// erasure until the last bearer can no longer be valid.
func sessionIssuance(ctx context.Context) error {
	d := db.From(ctx)
	schema := d.Schema()
	exists, err := schema.HasTable(ctx, "lukk_issuance")
	if err != nil {
		return err
	}
	if !exists {
		err = schema.Create(ctx, "lukk_issuance", func(t *db.Blueprint) {
			fid := t.String("family").Length(43)
			guard := t.String("guard_name").Length(48)
			if d.Dialect() == db.MySQL || d.Dialect() == db.MariaDB {
				fid.Charset("ascii").Collation("ascii_bin")
				guard.Charset("ascii").Collation("ascii_bin")
			}
			t.BigInteger("lifetime")
			t.BigInteger("access_until")
			t.BigInteger("expires").Index()
			t.Primary("family", "lifetime")
			t.Index("guard_name", "access_until", "lifetime")
		})
		if err != nil {
			return err
		}
	}
	// An older installation did not record its access lifetime. Preserve
	// the original family boundary and distinguish it from subsequent mints.
	_, err = db.Exec(ctx, `INSERT INTO lukk_issuance(family,guard_name,lifetime,access_until,expires)
		SELECT f.id,f.guard_name,0,0,f.expires+300 FROM lukk_families f
		WHERE NOT EXISTS (SELECT 1 FROM lukk_issuance i WHERE i.family=f.id)`)
	return err
}

// Existing local challenges keep their family foreign key and cascade.
// A co-issuer's family has no local row, so bind it separately.
func externalChallengeBinding(ctx context.Context) error {
	schema := db.From(ctx).Schema()
	if exists, err := schema.HasColumn(ctx, "lukk_challenges", "external_binding"); err != nil || exists {
		return err
	}
	return schema.Alter(ctx, "lukk_challenges", func(t *db.Blueprint) {
		t.Binary("external_binding").Length(32).Fixed().Nullable()
	})
}

// Existing digests cannot be mapped back to a guard. Leave them unassigned
// until another attempt supplies the owning guard.
func scopeLockouts(ctx context.Context) error {
	d := db.From(ctx)
	// Account purposes include the guard name. Match the case-sensitive
	// comparison used for session and identifier guards on every engine.
	if d.Dialect() == db.MySQL || d.Dialect() == db.MariaDB {
		if err := d.Schema().Alter(ctx, "lukk_lockouts", func(t *db.Blueprint) {
			t.String("purpose").Charset("utf8mb4").Collation("utf8mb4_bin").Change()
		}); err != nil {
			return err
		}
	}
	exists, err := d.Schema().HasColumn(ctx, "lukk_identifier_locks", "guard_name")
	if err != nil || exists {
		return err
	}
	return d.Schema().Alter(ctx, "lukk_identifier_locks", func(t *db.Blueprint) {
		c := t.String("guard_name").Length(48).Nullable()
		if d.Dialect() == db.MySQL || d.Dialect() == db.MariaDB {
			c.Charset("ascii").Collation("ascii_bin")
		}
	})
}

func passkeyMetadata(ctx context.Context) error {
	schema := db.From(ctx).Schema()
	for _, column := range []string{"aaguid", "transports"} {
		exists, err := schema.HasColumn(ctx, "lukk_credentials", column)
		if err != nil {
			return err
		}
		if !exists {
			err = schema.Alter(ctx, "lukk_credentials", func(t *db.Blueprint) {
				if column == "aaguid" {
					t.String(column).Length(36).Nullable()
				} else {
					t.Text(column).Nullable()
				}
			})
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func hostAccounts(ctx context.Context) error {
	d := db.From(ctx)
	schema := d.Schema()
	exists, err := schema.HasColumn(ctx, "lukk_users", "provider_key")
	if err != nil {
		return err
	}
	if !exists {
		err = schema.Alter(ctx, "lukk_users", func(t *db.Blueprint) {
			// Namespace (48), separator, and the canonical subject (255).
			c := t.String("provider_key").Length(304).Nullable()
			if d.Dialect() == db.MySQL || d.Dialect() == db.MariaDB {
				c.Charset("ascii").Collation("ascii_bin")
			}
		})
		if err != nil {
			return err
		}
	}
	indexed, err := schema.HasUnique(ctx, "lukk_users", "provider_key")
	if err != nil || indexed {
		return err
	}
	return schema.Alter(ctx, "lukk_users", func(t *db.Blueprint) { t.Unique("provider_key") })
}

func subjects(ctx context.Context) error {
	d := db.From(ctx)
	schema := d.Schema()
	exists, err := schema.HasTable(ctx, "lukk_subjects")
	if err != nil || exists {
		return err
	}
	return schema.Create(ctx, "lukk_subjects", func(t *db.Blueprint) {
		t.ForeignID("user_id").Primary().References("lukk_users", "id").CascadeOnDelete()
		c := t.String("subject").Length(255).Unique()
		if d.Dialect() == db.MySQL || d.Dialect() == db.MariaDB {
			c.Charset("ascii").Collation("ascii_bin")
		}
	})
}

func identifierFirstFailure(ctx context.Context) error {
	schema := db.From(ctx).Schema()
	exists, err := schema.HasColumn(ctx, "lukk_identifier_locks", "first_failed")
	if err != nil || exists {
		return err
	}
	return schema.Alter(ctx, "lukk_identifier_locks", func(t *db.Blueprint) {
		// Older rows have no reliable time for the initial attempt.
		t.BigInteger("first_failed").Nullable()
	})
}

func identifierLocks(ctx context.Context) error {
	schema := db.From(ctx).Schema()
	exists, err := schema.HasTable(ctx, "lukk_identifier_locks")
	if err != nil || exists {
		return err
	}
	return schema.Create(ctx, "lukk_identifier_locks", func(t *db.Blueprint) {
		t.Binary("subject").Length(32).Fixed().Primary()
		t.BigInteger("attempts")
		t.BigInteger("last_failed")
		t.BigInteger("locked").Nullable()
	})
}

func guards(ctx context.Context) error {
	d := db.From(ctx)
	schema := d.Schema()
	exists, err := schema.HasColumn(ctx, "lukk_families", "guard_name")
	if err != nil || exists {
		return err
	}
	return schema.Alter(ctx, "lukk_families", func(t *db.Blueprint) {
		c := t.String("guard_name").Length(48).Default("api")
		if d.Dialect() == db.MySQL || d.Dialect() == db.MariaDB {
			c.Charset("ascii").Collation("ascii_bin")
		}
		t.Index("guard_name", "user_id")
	})
}

func create(ctx context.Context) error {
	d := db.From(ctx)
	schema := d.Schema()
	// Token identifiers are case sensitive, even on a case-insensitive MySQL database.
	key := func(t *db.Blueprint, name string, n int) *db.Column {
		c := t.String(name).Length(n)
		if d.Dialect() == db.MySQL || d.Dialect() == db.MariaDB {
			c.Charset("ascii").Collation("ascii_bin")
		}
		return c
	}
	user := func(t *db.Blueprint, nullable bool) {
		c := t.ForeignID("user_id")
		if nullable {
			c.Nullable()
		}
		c.References("lukk_users", "id").CascadeOnDelete()
	}
	family := func(t *db.Blueprint, nullable bool) {
		c := key(t, "family", 43)
		if nullable {
			c.Nullable()
		}
		c.Index().References("lukk_families", "id").CascadeOnDelete()
	}
	tables := []struct {
		name   string
		define func(*db.Blueprint)
	}{
		{"lukk_users", func(t *db.Blueprint) {
			t.ID()
			t.String("name").Default("")
			for _, name := range []string{"email", "username"} {
				c := t.String(name).Nullable().Unique()
				if d.Dialect() == db.MySQL || d.Dialect() == db.MariaDB {
					c.Charset("utf8mb4").Collation("utf8mb4_bin")
				}
			}
			t.Binary("password")
			t.BigInteger("verified").Nullable()
			key(t, "handle", 43).Unique()
			t.Binary("totp").Nullable()
			t.BigInteger("confirmed").Nullable()
			t.BigInteger("last_step").Nullable()
			t.String("scope").Length(2048).Default("")
		}},
		{"lukk_families", func(t *db.Blueprint) {
			key(t, "id", 43).Primary()
			user(t, false)
			t.Index("user_id")
			t.BigInteger("created")
			t.BigInteger("expires").Index()
			for _, name := range []string{"claimed", "revoked", "rotated"} {
				t.BigInteger(name).Nullable()
			}
			t.String("amr")
			t.String("scope").Length(2048).Nullable()
		}},
		{"lukk_tokens", func(t *db.Blueprint) {
			t.Binary("digest").Length(32).Fixed().Primary()
			family(t, false)
			t.BigInteger("rotated").Nullable()
		}},
		{"lukk_challenges", func(t *db.Blueprint) {
			t.Binary("digest").Length(32).Fixed().Primary()
			t.String("kind")
			user(t, true)
			family(t, true)
			t.BigInteger("created")
			t.BigInteger("expires").Index()
			t.Binary("payload").Nullable()
			t.Index("user_id", "kind")
		}},
		{"lukk_recovery", func(t *db.Blueprint) {
			user(t, false)
			t.Binary("digest").Length(32).Fixed()
			t.Primary("user_id", "digest")
		}},
		{"lukk_credentials", func(t *db.Blueprint) {
			key(t, "id", 1364).Primary()
			user(t, false)
			t.Index("user_id")
			t.String("name").Nullable()
			t.BigInteger("created")
			t.BigInteger("last_used").Nullable()
			t.Binary("credential")
		}},
		{"lukk_limits", func(t *db.Blueprint) {
			t.Binary("bucket").Length(32).Fixed().Primary()
			t.BigInteger("attempts")
			t.BigInteger("expires").Index()
		}},
		{"lukk_lockouts", func(t *db.Blueprint) {
			user(t, false)
			t.String("purpose")
			t.BigInteger("attempts")
			t.BigInteger("first_failed")
			t.BigInteger("last_failed")
			t.BigInteger("locked").Nullable()
			t.Primary("user_id", "purpose")
		}},
		{"lukk_denials", func(t *db.Blueprint) {
			t.Binary("digest").Length(32).Fixed().Primary()
			t.BigInteger("expires").Index()
		}},
	}
	for _, table := range tables {
		// Also adopt the original standalone SQLite tables without losing sessions.
		exists, err := schema.HasTable(ctx, table.name)
		if err != nil {
			return err
		}
		if !exists {
			if err := schema.Create(ctx, table.name, table.define); err != nil {
				return err
			}
		}
	}
	return nil
}

// CreateResetTokens creates an optional dedicated reset store on the
// selected connection. Its account key can refer to a different database.
func CreateResetTokens(ctx context.Context, table string) error {
	return db.From(ctx).Schema().Create(ctx, table, func(t *db.Blueprint) {
		t.Binary("digest").Length(32).Fixed().Primary()
		t.String("kind")
		t.BigInteger("user_id").Unique()
		t.BigInteger("created")
		t.BigInteger("expires").Index()
		t.Binary("payload").Length(32).Fixed()
	})
}
