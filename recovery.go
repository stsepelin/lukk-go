package lukk

import (
	"context"
	"database/sql"
	"errors"
)

func recoverySetSize(count int) int { return min(100, max(1, count)) }

// factorOwner is an unlocked writer read for trusted model operations.
func (s *Server) factorOwner(ctx context.Context, subject string) (*account, error) {
	if s.extra || !s.cfg.TwoFactor {
		return nil, errors.New("two-factor enrollment is disabled")
	}
	writer := s.db.Writer()
	return bySubject(&repository{DB: writer, ctx: writer.Context(ctx), server: s}, subject)
}

// TwoFactorSecret returns the enrolled seed for trusted provider integrations,
// or an empty string when absent. Never expose this to HTTP clients or logs.
func (s *Server) TwoFactorSecret(ctx context.Context, subject string) (string, error) {
	a, err := s.factorOwner(ctx, subject)
	if err != nil || len(a.totp) == 0 {
		return "", err
	}
	seed, _, err := s.openFactor(a)
	return seed, err
}

// Native and imported markers are SHA-256 digests. A malformed marker in
// a store without fixed-length binary columns cannot be spent.
const remainingRecoverySQL = "SELECT count(*) FROM lukk_recovery WHERE user_id=? AND LENGTH(digest)=32"

// RecoveryCodesRemaining counts unused codes by public subject for trusted
// application code. Use CountRecoveryCodes for a bearer-authorized request.
func (s *Server) RecoveryCodesRemaining(ctx context.Context, subject string) (int, error) {
	a, err := s.factorOwner(ctx, subject)
	if err != nil {
		return 0, err
	}
	var n int
	err = s.row(ctx, remainingRecoverySQL, a.id).Scan(&n)
	return n, err
}

// UseRecoveryCode spends one code without granting a session or releasing
// a lock. This is a trusted storage operation. For sign-in use a challenge,
// which also verifies enrollment, account policy and the attempt budget.
func (s *Server) UseRecoveryCode(ctx context.Context, subject, code string) (bool, error) {
	a, err := s.factorOwner(ctx, subject)
	if err != nil || code == "" {
		return false, err
	}
	// A mismatched code never opens a write transaction. Test imported
	// bcrypt hashes before acquiring a lock, just like challenge redemption.
	_, hashes, _ := s.openFactor(a)
	check, err := (recoveryCheck{}).matchHashes(ctx, code, hashes)
	if err != nil {
		return false, err
	}
	var exists int
	err = s.row(ctx, "SELECT count(*) FROM lukk_recovery WHERE user_id=? AND digest=?", a.id, recoveryMarker(a.handle, code, check.match)).Scan(&exists)
	if err != nil || exists == 0 {
		return false, err
	}
	q := request{Server: s}
	var spent bool
	err = q.withFactor(ctx, subject, func() error {
		if q.a.id != a.id || q.a.handle != a.handle {
			return nil
		}
		var err error
		spent, err = q.spendRecovery(code, check.match)
		return err
	})
	return spent && err == nil, err
}

func recoveryMarker(handle, code, imported string) []byte {
	if imported != "" {
		return phpRecoveryDigest(handle, imported)
	}
	return digest(handle + code)
}

func (q *request) spendRecovery(code, imported string) (bool, error) {
	err := q.tx.deleteOne("DELETE FROM lukk_recovery WHERE user_id=? AND digest=?", q.a.id, recoveryMarker(q.a.handle, code, imported))
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if imported != "" {
		if err = q.forgetImportedCode(imported); err != nil {
			return false, err
		}
	}
	return true, nil
}
