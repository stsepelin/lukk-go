package lukk

import (
	"context"
	"database/sql"
	"errors"
)

// ErrInvalidRefreshToken covers missing, expired, revoked and replayed tokens.
var ErrInvalidRefreshToken = errors.New("invalid or expired refresh token")

// ErrRefreshReadConflict means that the unlocked lookup could not establish
// the grant of a live token. The transaction has not consumed it.
var ErrRefreshReadConflict = errors.New("lukk could not resolve the abilities for this refresh token: the pre-transaction read disagreed with the locked read. Nothing was consumed; retry.")

// InvalidRefreshTokenError gives trusted callers the reason for a refusal.
// Keep Reason out of client responses. Use errors.Is with ErrInvalidRefreshToken
// to handle all five outcomes without distinguishing them.
type InvalidRefreshTokenError struct {
	Reason string // unknown, revoked, expired, reuse, or unclaimed
}

func (*InvalidRefreshTokenError) Error() string { return ErrInvalidRefreshToken.Error() }
func (*InvalidRefreshTokenError) Unwrap() error { return ErrInvalidRefreshToken }

// RotateRefreshToken rotates a raw refresh secret. Callers handle transport
// and rate limits. A replay rejection commits family revocation before return.
func (s *Server) RotateRefreshToken(ctx context.Context, raw string) (TokenPair, error) {
	q := request{Server: s, now: s.now().Unix()}
	hash := s.refreshDigest(raw)
	if err := q.prepareRefresh(ctx, hash); err != nil {
		return TokenPair{}, err
	}
	var pair *TokenPair
	var reason string
	err := q.withTransaction(ctx, func() error {
		var err error
		pair, reason, err = q.rotate(hash)
		return err
	})
	if err != nil {
		return TokenPair{}, err
	}
	if pair == nil {
		return TokenPair{}, &InvalidRefreshTokenError{Reason: reason}
	}
	return *pair, nil
}

func sameScope(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// A nil pair without a storage error is a refusal that must commit.
func (q *request) rotate(hash []byte) (*TokenPair, string, error) {
	// Lock the subject before the family and token. Password resets and
	// session revocations acquire locks in the same order.
	snapshot := q.refreshSnapshot
	if snapshot == nil {
		// A miss or an already unusable snapshot still requires a writer
		// decision. In particular, a replay must revoke the whole family.
		f, _, err := q.cfg.RefreshTokens.FindByHash(q.tx.ctx, q.cfg.Guard, hash)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, "unknown", nil
		}
		if err != nil {
			return nil, "", err
		}
		snapshot = &f
	}
	var err error
	fid := snapshot.ID
	q.a, err = byID(q.tx, snapshot.UserID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "unknown", nil
	}
	if err != nil {
		return nil, "", err
	}
	f, err := q.cfg.RefreshTokens.FindFamilyForUpdate(q.tx.ctx, q.cfg.Guard, fid)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "unknown", nil
	}
	if err != nil {
		return nil, "", err
	}
	parent, err := q.cfg.RefreshTokens.FindForUpdate(q.tx.ctx, hash)
	rotated := parent.Rotated
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "unknown", nil
	}
	if err != nil {
		return nil, "", err
	}
	if parent.Family != fid || f.ID != fid || f.GuardName != q.cfg.Guard || f.UserID != q.a.id {
		return nil, "unknown", nil
	}
	// Waiting for any of the three locks can cross a security deadline.
	q.now = q.Server.now().Unix()
	reason := rotationFailure(q.now, f.Expires, rotated, f.Revoked != nil, q.cfg.Grace)
	if reason == "reuse" {
		err = q.revokeFamily(fid)
		q.record(Event{Kind: RefreshTokenReused, FamilyID: fid})
		return nil, reason, err
	}
	if reason != "" {
		return nil, reason, nil
	}
	if denied, err := q.reconcileRevocation(fid); err != nil || denied {
		return nil, "revoked", err
	}
	if ok, err := q.claim(&f); !ok || err != nil {
		return nil, "unclaimed", err
	}
	// The transaction rolls back any tentative claim on a conflict.
	// Never resolve a missed application hook under the rotation locks.
	if q.refreshSnapshot == nil || !sameScope(snapshot.Scope, f.Scope) ||
		q.mint == nil && (q.cfg.Hooks.AbilitiesUsing != nil || q.cfg.Hooks.TokenClaimsUsing != nil) {
		return nil, "", ErrRefreshReadConflict
	}
	if rotated == nil {
		if err = q.cfg.RefreshTokens.MarkRotated(q.tx.ctx, hash, q.now); err != nil {
			return nil, "", err
		}
	}
	if err = q.cfg.RefreshTokens.TouchRotation(q.tx.ctx, q.cfg.Guard, fid, q.now); err != nil {
		return nil, "", err
	}

	pair, err := q.issue(&f)
	if err != nil {
		return nil, "", err
	}
	// A logout can publish while the successor is being signed or stored.
	if denied, err := q.reconcileRevocation(fid); err != nil || denied {
		return nil, "revoked", err
	}
	if rotated != nil {
		var live int
		live, err = q.cfg.RefreshTokens.CountLive(q.tx.ctx, fid)
		if live > q.cfg.ForkThreshold {
			q.record(Event{Kind: RefreshFamilyForked, FamilyID: fid, LiveTokens: live})
		}
	}
	return &pair, "", err
}

// A denylist marker may precede the writer's UPDATE. Finish the revocation
// under the family lock so expiry of the shared marker cannot revive a
// refresh token. Already revoked rows return before reaching this point.
func (q *request) reconcileRevocation(fid string) (bool, error) {
	denied, err := q.deniedByStore(q.tx.ctx, "", fid)
	if err != nil || !denied {
		return false, err
	}
	return true, q.revokeFamily(fid)
}
