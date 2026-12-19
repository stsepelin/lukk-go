package lukk

import (
	"context"
	"errors"
	"time"

	"github.com/stsepelin/lukk-go/models"
)

// RevocationStore publishes revocations to other services. Configure a separate
// namespace per guard. Empty tokenID means a family-only lookup. Empty familyID
// means a token-only lookup. Writes must be idempotent and never shorten TTLs.
// Database-backed implementations should use the supplied transaction context.
type RevocationStore interface {
	Denylist
	RevokeToken(ctx context.Context, tokenID string, until time.Time) error
	RevokeFamily(ctx context.Context, familyID string, until time.Time) error
}

func (s *Server) deniedByStore(ctx context.Context, jti, fid string) (bool, error) {
	if s.cfg.Denylist == nil {
		return false, nil
	}
	return s.cfg.Denylist.Revoked(ctx, jti, fid)
}

func (s *Server) publishRevocation(ctx context.Context, id string, expires int64) error {
	if s.cfg.Denylist == nil {
		return nil
	}
	// Cover the longest access lifetime in use and any longer bearer
	// actually presented. Refresh revocation persists on the family row.
	until, err := s.familyDeadline(ctx, expires)
	if err != nil {
		return err
	}
	return s.cfg.Denylist.RevokeFamily(ctx, id, time.Unix(until, 0))
}

func (q *request) presentedExpiry() int64 {
	if q.claims != nil && q.claims.ExpiresAt != nil {
		return q.claims.ExpiresAt.Unix()
	}
	return 0
}

func (q *request) revokeFamily(id string) error {
	if err := q.publishRevocation(q.tx.ctx, id, q.presentedExpiry()); err != nil {
		return err
	}
	return q.cfg.RefreshTokens.RevokeFamily(q.tx.ctx, q.cfg.Guard, id, q.now)
}

// SessionsForSubject returns guard-scoped session metadata, including
// revoked families still retained for auditing. Call after authorizing access.
func (s *Server) SessionsForSubject(ctx context.Context, subject string) ([]models.Family, error) {
	q := request{Server: s}
	var families []models.Family
	err := q.withAccount(ctx, 0, subject, func() error {
		var err error
		families, err = q.tx.families(q.a.id)
		return err
	})
	if err != nil {
		return nil, err
	}
	return families, nil
}

func (tx *repository) families(userID int64) ([]models.Family, error) {
	s := tx.server
	families, err := s.cfg.RefreshTokens.AllForUser(tx.ctx, s.cfg.Guard, userID)
	if err != nil {
		return nil, err
	}
	for _, f := range families {
		if f.GuardName != s.cfg.Guard || f.UserID != userID || f.ID == "" {
			return nil, errors.New("session repository returned another account")
		}
	}
	return families, nil
}

// RevokeOtherSessions checks the presented grant and keeps only its family.
func (s *Server) RevokeOtherSessions(ctx context.Context, access string) error {
	return s.revokeFromBearer(ctx, access, true)
}

// RevokeAllSessions checks the presented grant and ends every session for
// the account on this guard, including the caller.
func (s *Server) RevokeAllSessions(ctx context.Context, access string) error {
	if s.cfg.DisableLogoutAll {
		return errors.New("logout all is disabled")
	}
	return s.revokeFromBearer(ctx, access, false)
}

func (s *Server) revokeFromBearer(ctx context.Context, access string, keepCurrent bool) error {
	q, err := s.bearerAction(ctx, "", access, nil)
	if err != nil {
		return err
	}
	return q.withSession(ctx, AbilitySessions, func() (*AuthError, error) {
		return q.revokeFromSession(keepCurrent)
	})
}

func (q *request) revokeFamilies(except string) error {
	tx, s, userID := q.tx, q.Server, q.a.id
	if s.cfg.Denylist != nil {
		// Respect an application's own identifier format for custom stores.
		switch s.cfg.RefreshTokens.(type) {
		case DatabaseRefreshTokens, *DatabaseRefreshTokens:
			except = databaseFamilyException(tx.ctx, except)
		}
		families, err := tx.families(userID)
		if err != nil {
			return err
		}
		until, err := s.familyDeadline(tx.ctx, q.presentedExpiry())
		if err != nil {
			return err
		}
		for _, f := range families {
			if f.ID == except || f.Revoked != nil {
				continue
			}
			if err = s.cfg.Denylist.RevokeFamily(tx.ctx, f.ID, time.Unix(until, 0)); err != nil {
				return err
			}
			// A session created during publication was not denylisted.
			// Restrict the local write to the same set of family IDs.
			if err = s.cfg.RefreshTokens.RevokeFamily(tx.ctx, s.cfg.Guard, f.ID, q.now); err != nil {
				return err
			}
		}
		return nil
	}
	return s.cfg.RefreshTokens.RevokeUserFamilies(tx.ctx, s.cfg.Guard, userID, except, q.now)
}
