package lukk

import (
	"context"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/db"
	"go.laravel.com/schema"
)

// PasskeyRepository stores sealed WebAuthn credentials. The account is
// locked before AllForUser or UpdateCredential. The latter must atomically
// compare the previous ciphertext and return false on deletion or conflict.
// Store returns false for a duplicate ID. SummariesForUser omits the key.
// Scope records by PasskeyGuard(ctx) except for duplicate-ID detection.
type PasskeyRepository interface {
	Store(context.Context, models.Passkey) (bool, error)
	FindByCredentialID(context.Context, string) (models.Passkey, error)
	AllForUser(context.Context, int64) ([]models.Passkey, error)
	SummariesForUser(context.Context, int64) ([]models.Passkey, error)
	CredentialIDsFor(context.Context, int64) ([]string, error)
	UpdateCredential(ctx context.Context, userID int64, id string, previous, updated []byte, used int64) (bool, error)
	Delete(ctx context.Context, userID int64, id string) (bool, error)
	DeleteForUser(context.Context, int64) error
	PruneOrphaned(context.Context) error
}

// DatabasePasskeys scopes credentials when a package registers multiple
// guards. Standalone servers default to a shared store. Credential IDs are
// unique across guards, including credentials with no known owner.
type DatabasePasskeys struct{}

type passkeyGuardKey struct{}

// PasskeyGuard returns the guard that owns credentials for this repository
// call. An empty scope denotes a standalone or single-guard installation.
// Unassigned rows must not authenticate in a multi-guard installation.
func PasskeyGuard(ctx context.Context) string {
	guard, _ := ctx.Value(passkeyGuardKey{}).(string)
	return guard
}

// Bind the guard even when a custom repository delegates to embedded
// DatabasePasskeys methods. Clear stale scope in a nested standalone action.
func (s *Server) passkeyContext(ctx context.Context) context.Context {
	if PasskeyGuard(ctx) == s.passkeyGuard {
		return ctx
	}
	return context.WithValue(ctx, passkeyGuardKey{}, s.passkeyGuard)
}

func scopedPasskeyQuery(ctx context.Context, query string, args ...any) (string, []any) {
	if guard := PasskeyGuard(ctx); guard != "" {
		query += " AND guard_name=?"
		args = append(args, guard)
	}
	return query, args
}

const passkeyMetadata = "id,user_id,name,created,last_used,aaguid,transports"

func (DatabasePasskeys) Store(ctx context.Context, key models.Passkey) (bool, error) {
	query := "INSERT INTO lukk_credentials(" + passkeyMetadata + ",credential) VALUES(?,?,?,?,?,?,?,?)"
	args := []any{key.ID, key.UserID, key.Name, key.Created, key.LastUsed, key.AAGUID, key.Transports, key.Credential}
	if guard := PasskeyGuard(ctx); guard != "" {
		query = "INSERT INTO lukk_credentials(" + passkeyMetadata + ",credential,guard_name) VALUES(?,?,?,?,?,?,?,?,?)"
		args = append(args, guard)
	}
	d := db.From(ctx)
	if d.Dialect() != db.MySQL && d.Dialect() != db.MariaDB {
		query += " ON CONFLICT(id) DO NOTHING"
	}
	result, err := db.Exec(ctx, query, args...)
	if db.IsUniqueViolation(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}

func (DatabasePasskeys) FindByCredentialID(ctx context.Context, id string) (models.Passkey, error) {
	query, args := scopedPasskeyQuery(ctx, "SELECT "+passkeyMetadata+",credential FROM lukk_credentials WHERE id=? AND user_id IS NOT NULL", id)
	return selectRecord[models.Passkey](ctx, query, args...)
}

func (DatabasePasskeys) AllForUser(ctx context.Context, uid int64) ([]models.Passkey, error) {
	query, args := scopedPasskeyQuery(ctx, "SELECT "+passkeyMetadata+",credential FROM lukk_credentials WHERE user_id=?", uid)
	return db.Select[models.Passkey](ctx, forUpdate(ctx, query+" ORDER BY created,id"), args...)
}

func (DatabasePasskeys) SummariesForUser(ctx context.Context, uid int64) ([]models.Passkey, error) {
	// Account export and reset also run on installations without passkeys.
	// Check inside the repository so alternate stores still receive the call.
	if ok, err := schema.HasTable(ctx, "lukk_credentials"); err != nil || !ok {
		return nil, err
	}
	// Reset deletes the returned IDs. Use a current read under repeatable read.
	query, args := scopedPasskeyQuery(ctx, "SELECT "+passkeyMetadata+" FROM lukk_credentials WHERE user_id=?", uid)
	return db.Select[models.Passkey](ctx, forUpdate(ctx, query+" ORDER BY created,id"), args...)
}

func (DatabasePasskeys) CredentialIDsFor(ctx context.Context, uid int64) ([]string, error) {
	query, args := scopedPasskeyQuery(ctx, "SELECT id FROM lukk_credentials WHERE user_id=?", uid)
	return db.Select[string](ctx, forUpdate(ctx, query+" ORDER BY id"), args...)
}

func (DatabasePasskeys) UpdateCredential(ctx context.Context, uid int64, id string, previous, updated []byte, used int64) (bool, error) {
	query, args := scopedPasskeyQuery(ctx, "UPDATE lukk_credentials SET credential=?,last_used=? WHERE id=? AND user_id=? AND credential=?", updated, used, id, uid, previous)
	result, err := db.Exec(ctx, query, args...)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}

func (DatabasePasskeys) Delete(ctx context.Context, uid int64, id string) (bool, error) {
	query, args := scopedPasskeyQuery(ctx, "DELETE FROM lukk_credentials WHERE id=? AND user_id=?", id, uid)
	result, err := db.Exec(ctx, query, args...)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}

func (DatabasePasskeys) DeleteForUser(ctx context.Context, uid int64) error {
	if ok, err := schema.HasTable(ctx, "lukk_credentials"); err != nil || !ok {
		return err
	}
	query, args := scopedPasskeyQuery(ctx, "DELETE FROM lukk_credentials WHERE user_id=?", uid)
	_, err := db.Exec(ctx, query, args...)
	return err
}
func (DatabasePasskeys) PruneOrphaned(ctx context.Context) error {
	_, err := pruneCredentials(ctx, nil)
	return err
}
