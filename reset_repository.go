package lukk

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/db"
	"go.laravel.com/schema"
)

// ResetTokenRepository holds one reset request per local account. Writes
// receive the selected writer transaction. The token and email are hashed
// before they reach the repository. Owner is an unlocked hint only. Consume
// must atomically match the live token, account and email before deleting it.
// The link remains live at the exact expiry instant.
// A miss returns sql.ErrNoRows from Owner and false, nil from Consume.
// RequestedAt reports a retained row for the current address even if it
// is too old to redeem. Erasure removes requests for any prior address too.
type ResetTokenRepository interface {
	RequestedAt(ctx context.Context, userID int64, emailDigest []byte) (*int64, error)
	Replace(ctx context.Context, token models.Challenge) error
	Owner(ctx context.Context, hash []byte) (int64, error)
	Consume(ctx context.Context, userID int64, hash, emailDigest []byte, now time.Time) (bool, error)
	DeleteForUser(ctx context.Context, userID int64) error
	PruneExpired(ctx context.Context, now time.Time) error
}

// DatabaseResetTokens defaults to the existing local challenge table.
// Use migrations.CreateResetTokens for a dedicated table. Give each
// independent user store its own table because local IDs can overlap.
type DatabaseResetTokens struct{ Table string }

func (r DatabaseResetTokens) table() string { return cmp.Or(r.Table, "lukk_challenges") }
func (r DatabaseResetTokens) requests() *db.Query {
	return db.Table(r.table()).WhereEq("kind", "reset")
}

func (r DatabaseResetTokens) RequestedAt(ctx context.Context, uid int64, emailDigest []byte) (*int64, error) {
	if ok, err := schema.HasTable(ctx, r.table()); err != nil || !ok {
		return nil, err
	}
	created, err := r.requests().
		WhereEq("user_id", uid).
		WhereEq("payload", emailDigest).
		OrderByDesc("created").
		LockForUpdate().
		Value[int64](ctx, "created")
	if db.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &created, nil
}

func (r DatabaseResetTokens) Replace(ctx context.Context, token models.Challenge) error {
	if token.UserID == nil || *token.UserID <= 0 || token.Kind != "reset" || len(token.Digest) != 32 || len(token.Payload) != 32 || token.Expires <= token.Created {
		return errors.New("invalid password reset record")
	}
	if _, err := r.requests().WhereEq("user_id", *token.UserID).Delete(ctx); err != nil {
		return err
	}
	return db.Table(r.table()).Insert(ctx, db.Values{
		"user_id": *token.UserID, "kind": token.Kind,
		"digest": token.Digest, "payload": token.Payload,
		"created": token.Created, "expires": token.Expires,
	})
}

func (r DatabaseResetTokens) Owner(ctx context.Context, hash []byte) (int64, error) {
	id, err := r.requests().WhereEq("digest", hash).Value[int64](ctx, "user_id")
	if db.IsNotFound(err) {
		return 0, sql.ErrNoRows
	}
	return id, err
}

// PHP's database broker stores whole seconds and tests whether the
// deadline is in the past. It still accepts the exact instant of expiry.
func resetExpiredThrough(now time.Time) int64 {
	return now.Add(-time.Nanosecond).Unix()
}

func (r DatabaseResetTokens) Consume(ctx context.Context, uid int64, hash, emailDigest []byte, now time.Time) (bool, error) {
	n, err := r.requests().
		WhereEq("user_id", uid).
		WhereEq("digest", hash).
		WhereEq("payload", emailDigest).
		WhereGt("expires", resetExpiredThrough(now)).
		Delete(ctx)
	return n == 1, err
}

func (r DatabaseResetTokens) DeleteForUser(ctx context.Context, uid int64) error {
	if ok, err := schema.HasTable(ctx, r.table()); err != nil || !ok {
		return err
	}
	_, err := r.requests().WhereEq("user_id", uid).Delete(ctx)
	return err
}

func (r DatabaseResetTokens) PruneExpired(ctx context.Context, now time.Time) error {
	if ok, err := schema.HasTable(ctx, r.table()); err != nil || !ok {
		return err
	}
	_, err := r.requests().WhereLe("expires", resetExpiredThrough(now)).Delete(ctx)
	return err
}

// The built-in store is swept along with the other local challenges.
// An embedded implementation may override deletion or pruning.
func (c Config) usesChallengeResets() bool {
	store, ok := c.ResetTokens.(DatabaseResetTokens)
	return c.ResetTokens == nil || ok && store.table() == "lukk_challenges"
}

func (c Config) validateResetStore() error {
	if c.ResetDatabase != nil && (c.ResetConnection != "" || c.ResetDatabase.InTransaction()) {
		return errors.New("reset database must be a pool without a named connection")
	}
	if store, ok := c.ResetTokens.(interface{ table() string }); ok {
		table := store.table()
		if !identifierName.MatchString(table) {
			return errors.New("invalid reset token table")
		}
		if (c.ResetConnection != "" || c.ResetDatabase != nil) && table == "lukk_challenges" {
			return errors.New("a separate reset connection requires a dedicated reset table")
		}
	}
	return nil
}

func (tx *repository) resetWriter() context.Context {
	return tx.server.resetWriter(tx.ctx)
}

func (s *Server) resetWriter(ctx context.Context) context.Context {
	source := hostSource{name: s.cfg.ResetConnection, pool: s.cfg.ResetDatabase}
	return db.Writer(source.context(ctx))
}

// Open a separate reset transaction only for operations using the broker.
// Reuse the directory transaction if both select the same connection.
func (tx *repository) resetContext() (context.Context, error) {
	if tx.resets != nil {
		return tx.resets.Context(tx.ctx), nil
	}
	ctx := tx.resetWriter()
	if db.InTransaction(ctx) {
		return ctx, nil
	}
	remote, err := db.From(ctx).Begin(ctx)
	if err != nil {
		return nil, err
	}
	tx.resets = remote
	return remote.Context(ctx), nil
}

func (q *request) forgetReset() error {
	ctx, err := q.tx.resetContext()
	if err != nil {
		return err
	}
	return q.cfg.ResetTokens.DeleteForUser(ctx, q.a.id)
}
