package lukk

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/db"
	"go.laravel.com/schema"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
)

// RefreshTokenRepository owns both families and their rotating secrets.
// FindByHash returns a snapshot for preflight only. Rotation locks the
// user, then the family, then the token and revalidates the snapshot.
// Implementations use the supplied connection and must never commit it.
// Return sql.ErrNoRows for missing records. Only digests reach storage.
type RefreshTokenRepository interface {
	FindByHash(ctx context.Context, guard string, hash []byte) (models.Family, models.RefreshToken, error)
	FindFamilyForUpdate(ctx context.Context, guard, id string) (models.Family, error)
	CreateFamily(context.Context, models.Family) error
	Claim(ctx context.Context, guard, id string, now int64) error
	TouchRotation(ctx context.Context, guard, id string, now int64) error
	FindForUpdate(context.Context, []byte) (models.RefreshToken, error)
	Persist(context.Context, models.RefreshToken) error
	MarkRotated(context.Context, []byte, int64) error
	CountLive(context.Context, string) (int, error)
	Revoked(ctx context.Context, guard, id string, jtiDigest []byte, now int64) (bool, error)
	SpendBearer(ctx context.Context, guard, id string, userID int64, jtiDigest []byte, now int64) (bool, error)
	RevokeFamily(ctx context.Context, guard, id string, now int64) error
	RevokeUserFamilies(ctx context.Context, guard string, userID int64, except string, now int64) error
	AllForUser(ctx context.Context, guard string, userID int64) ([]models.Family, error)
	// DeleteForUser erases only ErasureGuard(ctx). Pruning covers the connection.
	DeleteForUser(context.Context, int64) error
	PruneExpired(context.Context, int64) error
}

// RefreshHistoryRepository provides one record per token for account exports.
// Repositories without history continue to export their family summaries.
type RefreshHistoryRepository interface {
	HistoryForUser(ctx context.Context, guard string, userID int64) ([]models.SessionRecord, error)
}

type DatabaseRefreshTokens struct{ now func() time.Time }

const familyColumns = "id,user_id,guard_name,created,expires,claimed,revoked,rotated,amr,scope"

func (DatabaseRefreshTokens) FindByHash(ctx context.Context, guard string, hash []byte) (models.Family, models.RefreshToken, error) {
	var f models.Family
	t := models.RefreshToken{Digest: hash}
	const query = `SELECT f.id,f.user_id,f.guard_name,f.created,f.expires,f.claimed,f.revoked,f.rotated,f.amr,f.scope,t.created,t.rotated
 FROM lukk_tokens t JOIN lukk_families f ON f.id=t.family WHERE t.digest=? AND f.guard_name=? AND f.user_id IS NOT NULL`
	d := db.From(ctx).Writer()
	err := d.QueryRowContext(ctx, bind(d, query), hash, guard).Scan(&f.ID, &f.UserID, &f.GuardName, &f.Created, &f.Expires, &f.Claimed, &f.Revoked, &f.Rotated, &f.AMR, &f.Scope, &t.Created, &t.Rotated)
	t.Family = f.ID
	return f, t, err
}

func (DatabaseRefreshTokens) FindFamilyForUpdate(ctx context.Context, guard, id string) (models.Family, error) {
	return selectRecord[models.Family](ctx, forUpdate(ctx, "SELECT "+familyColumns+" FROM lukk_families WHERE id=? AND guard_name=? AND user_id IS NOT NULL"), id, guard)
}

func (DatabaseRefreshTokens) CreateFamily(ctx context.Context, f models.Family) error {
	_, err := db.Exec(ctx, "INSERT INTO lukk_families("+familyColumns+") VALUES(?,?,?,?,?,?,?,?,?,?)", f.ID, f.UserID, f.GuardName, f.Created, f.Expires, f.Claimed, f.Revoked, f.Rotated, f.AMR, f.Scope)
	return err
}
func (DatabaseRefreshTokens) Claim(ctx context.Context, guard, id string, now int64) error {
	_, err := db.Exec(ctx, "UPDATE lukk_families SET claimed=? WHERE id=? AND guard_name=? AND claimed IS NULL", now, id, guard)
	return err
}
func (DatabaseRefreshTokens) TouchRotation(ctx context.Context, guard, id string, now int64) error {
	_, err := db.Exec(ctx, "UPDATE lukk_families SET rotated=? WHERE id=? AND guard_name=?", now, id, guard)
	return err
}

func (DatabaseRefreshTokens) Revoked(ctx context.Context, guard, id string, jtiDigest []byte, now int64) (bool, error) {
	allowed, err := db.SelectOne[bool](db.Writer(ctx), `SELECT EXISTS(SELECT 1 FROM lukk_families WHERE id=? AND guard_name=? AND user_id IS NOT NULL AND revoked IS NULL AND expires>=?
 AND NOT EXISTS(SELECT 1 FROM lukk_denials WHERE digest=? AND expires>?))`, id, guard, now, jtiDigest, now)
	return !allowed, err
}
func (DatabaseRefreshTokens) SpendBearer(ctx context.Context, guard, id string, userID int64, jtiDigest []byte, now int64) (bool, error) {
	result, err := db.Exec(ctx, `UPDATE lukk_families SET revoked=? WHERE id=? AND guard_name=? AND user_id=? AND revoked IS NULL AND expires>=?
 AND NOT EXISTS(SELECT 1 FROM lukk_denials WHERE digest=? AND expires>?)`, now, id, guard, userID, now, jtiDigest, now)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}
func (DatabaseRefreshTokens) RevokeFamily(ctx context.Context, guard, id string, now int64) error {
	_, err := db.Exec(ctx, "UPDATE lukk_families SET revoked=? WHERE id=? AND guard_name=? AND revoked IS NULL", now, id, guard)
	return err
}

// Only identifiers issued by this package can exempt a database family
// from bulk revocation. Keep accepting the old 32-byte base64url IDs.
func databaseFamilyException(ctx context.Context, id string) string {
	if len(id) == 43 && possibleLocalID.MatchString(id) || rule.UUID.Validate(ctx, validation.Field{Value: id, Present: true}) == nil {
		return id
	}
	return ""
}

func (DatabaseRefreshTokens) RevokeUserFamilies(ctx context.Context, guard string, userID int64, except string, now int64) error {
	// The caller holds the account lock. Read families in lock order on
	// the writer, including changes newer than a MySQL transaction snapshot.
	// Only revoke those IDs, leaving a concurrent sign-in alone.
	live := db.Table("lukk_families").WhereEq("user_id", userID).WhereEq("guard_name", guard).WhereNull("revoked")
	if except = databaseFamilyException(ctx, except); except != "" {
		live = live.Where("id", "<>", except)
	}
	ids, err := live.OrderBy("id").LockForUpdate().Pluck[string](db.Writer(ctx), "id")
	if err != nil {
		return err
	}
	// Bound the number of bind parameters even for large accounts.
	for batch := range slices.Chunk(ids, 500) {
		if _, err := live.WhereIn("id", batch).Update(ctx, db.Values{"revoked": now}); err != nil {
			return err
		}
	}
	return nil
}
func (DatabaseRefreshTokens) AllForUser(ctx context.Context, guard string, userID int64) ([]models.Family, error) {
	// A reset may have established a repeatable-read snapshot before
	// locking the user. Revocation must see families committed since then.
	query := "SELECT " + familyColumns + " FROM lukk_families WHERE user_id=? AND guard_name=? ORDER BY created DESC,id"
	if db.InTransaction(ctx) {
		query = forUpdate(ctx, query)
	}
	return db.Select[models.Family](db.Writer(ctx), query, userID, guard)
}

func (DatabaseRefreshTokens) HistoryForUser(ctx context.Context, guard string, userID int64) ([]models.SessionRecord, error) {
	return db.Select[models.SessionRecord](ctx, `SELECT f.id,f.guard_name,f.user_id,f.created AS authenticated,f.expires,
        t.created,t.rotated,f.revoked,f.amr
        FROM lukk_families f JOIN lukk_tokens t ON t.family=f.id
        WHERE f.user_id=? AND f.guard_name=?
        ORDER BY COALESCE(t.created,f.created),f.id,CASE WHEN t.rotated IS NULL THEN 1 ELSE 0 END,t.rotated`, userID, guard)
}

func (DatabaseRefreshTokens) DeleteForUser(ctx context.Context, userID int64) error {
	_, err := db.Exec(ctx, "DELETE FROM lukk_families WHERE user_id=? AND guard_name=?", userID, ErasureGuard(ctx))
	return err
}
func (DatabaseRefreshTokens) PruneExpired(ctx context.Context, now int64) error {
	// Without a report, the foreign key cascade handles the entire family
	// in a single statement even when called outside a transaction.
	if ok, err := schema.HasTable(ctx, "lukk_families"); err != nil || !ok {
		return err
	}
	_, err := db.Table("lukk_families").Where("expires", "<", now).Delete(ctx)
	return err
}
func (DatabaseRefreshTokens) FindForUpdate(ctx context.Context, hash []byte) (models.RefreshToken, error) {
	return selectRecord[models.RefreshToken](ctx, forUpdate(ctx, "SELECT digest,family,created,rotated FROM lukk_tokens WHERE digest=?"), hash)
}
func (DatabaseRefreshTokens) Persist(ctx context.Context, t models.RefreshToken) error {
	_, err := db.Exec(ctx, "INSERT INTO lukk_tokens(digest,family,created) VALUES(?,?,?)", t.Digest, t.Family, t.Created)
	return err
}
func (DatabaseRefreshTokens) MarkRotated(ctx context.Context, hash []byte, now int64) error {
	res, err := db.Exec(ctx, "UPDATE lukk_tokens SET rotated=? WHERE digest=? AND rotated IS NULL", now, hash)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n != 1 {
		return errors.New("refresh parent changed")
	}
	return err
}
func (r DatabaseRefreshTokens) CountLive(ctx context.Context, family string) (int, error) {
	const live = " FROM lukk_tokens t JOIN lukk_families f ON f.id=t.family WHERE t.family=? AND t.rotated IS NULL AND f.user_id IS NOT NULL AND f.revoked IS NULL AND f.expires>=?"
	clock := r.now
	if clock == nil {
		clock = time.Now
	}
	now := clock().Unix()
	// A MySQL snapshot may predate another committed grace rotation.
	if d := db.From(ctx).Dialect(); d == db.MySQL || d == db.MariaDB {
		return db.SelectOne[int](ctx, "SELECT count(*) FROM (SELECT t.digest"+live+" FOR UPDATE) AS live", family, now)
	}
	return db.SelectOne[int](ctx, "SELECT count(*)"+live, family, now)
}

// ResolveRotationTime returns Unix seconds for a rotation read from a
// zone-less local datetime by a custom RefreshTokenRepository. Pass the
// time in the writer's location. The built-in repository stores Unix
// seconds directly and never needs this conversion.
//
// In a repeated hour, use the latest occurrence no more than five seconds
// ahead of the reader. If both are later, preserve the original reading.
func ResolveRotationTime(read, now time.Time) int64 {
	latest := read.Unix()
	limit := now.Add(5 * time.Second).Unix()
	_, offset := read.Zone()
	// Inspect both sides of a possible clock change. Transitions need
	// not move the clock by a whole hour (e.g. Australia/Lord_Howe).
	for _, step := range []time.Duration{-24 * time.Hour, 24 * time.Hour} {
		_, other := read.Add(step).Zone()
		if other == offset {
			continue
		}
		candidate := read.Add(time.Duration(offset-other) * time.Second)
		// The two instants have the same wall time only if this offset
		// actually applied at the candidate instant.
		if _, actual := candidate.Zone(); actual == other && candidate.Unix() <= limit {
			if latest > limit {
				latest = candidate.Unix()
			} else {
				latest = max(latest, candidate.Unix())
			}
		}
	}
	return latest
}
