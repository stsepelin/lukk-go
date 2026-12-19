package lukk

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/stsepelin/lukk-go/models"
)

func (q *request) accountSubject(purpose string) LockoutSubject {
	return LockoutSubject{Guard: q.cfg.Guard, UserID: q.a.id, Purpose: guardPurpose(q.cfg.Guard, purpose)}
}
func (q *request) identifierSubject(id string) LockoutSubject {
	return LockoutSubject{Guard: q.cfg.Guard, Purpose: "login", IdentifierDigest: q.bucket("identifier:" + foldIdentifier(id))}
}

func (q *request) authenticate(purpose string, correct bool) (bool, error) {
	if q.cfg.LockoutAttempts == 0 {
		return correct, nil
	}
	key := q.accountSubject(purpose)
	row, err := q.cfg.Lockouts.Lock(q.tx.ctx, key, q.now)
	if err != nil {
		return false, err
	}
	if q.held(row.Locked) {
		q.lockedAt = row.Locked
		return false, nil
	}
	if row.Locked != nil || correct {
		if row.Attempts > 0 {
			if err = q.cfg.Lockouts.Release(q.tx.ctx, key); err != nil {
				return false, err
			}
		}
		if correct {
			return true, nil
		}
	}
	return false, q.recordFailure(key, row, Event{Kind: AccountLocked, Purpose: purpose})
}

func (q *request) recordFailure(key LockoutSubject, row models.Lockout, notice Event) error {
	if row.Locked != nil {
		row.Attempts = 0
		row.Locked = nil
	}
	if row.Attempts == 0 {
		row.FirstFailed = &q.now
	}
	row.LastFailed = q.now
	row.Attempts++
	if row.Attempts >= q.cfg.LockoutAttempts {
		row.Locked = &q.now
		q.record(notice)
	}
	return q.cfg.Lockouts.RecordFailure(q.tx.ctx, key, row)
}

func (q *request) held(at *int64) bool {
	return lockoutActive(at, q.Server.now(), q.cfg.ReleaseAfter)
}

// A retry hint measures absolute clock distance, independent of whether
// the lock is still active. At the exact deadline its value is zero.
func lockoutAvailableIn(at *int64, now time.Time, after int64) (int64, bool) {
	if at == nil || after <= 0 {
		return 0, false
	}
	elapsed := now.Sub(time.Unix(*at, 0)).Abs()
	return max(0, after-int64(elapsed/time.Second)), true
}

func (q *request) lockedError(field string) *AuthError {
	msg := "This account is locked. Contact support to restore access."
	seconds, ok := lockoutAvailableIn(q.lockedAt, q.Server.now(), q.cfg.ReleaseAfter)
	if ok {
		msg = fmt.Sprintf("Too many login attempts. Please try again in %d seconds.", seconds)
		seconds = max(1, seconds)
	}
	return &AuthError{Status: 423, Message: msg, Fields: fieldErrors{field: msg}, RetryAfter: time.Duration(seconds) * time.Second}
}

func (q *request) checkIdentifierLock(ctx context.Context) error {
	row, err := q.cfg.Lockouts.Find(q.db.Context(ctx), q.identifierSubject(q.identifier()))
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err == nil && q.held(row.Locked) {
		q.lockedAt = row.Locked
	}
	return err
}

// Lock the identifier before the account counter, even when the lookup
// found no user. This preserves identical refusal behavior for both.
func (q *request) loginAttempt(correct bool) (bool, error) {
	if q.attempts != nil {
		if err := q.finishLogin(correct); err != nil {
			return false, err
		}
		// An application authenticator can resolve a different login alias.
		// Its target still has to pass the account lock.
		if correct && q.attempts[len(q.attempts)-1].key.UserID != q.a.id {
			return q.authenticate("login", true)
		}
		return correct, nil
	}
	if q.cfg.LockoutAttempts == 0 {
		return correct, nil
	}
	if q.identifier() == "" {
		// A custom authenticator may resolve the user from other fields.
		// There is no identifier to charge, but the account lock still applies.
		if correct && q.customID > 0 {
			return q.authenticate("login", true)
		}
		return false, nil
	}
	key := q.identifierSubject(q.identifier())
	row, err := q.cfg.Lockouts.Lock(q.tx.ctx, key, q.now)
	if err != nil {
		return false, err
	}
	if q.held(row.Locked) {
		q.lockedAt = row.Locked
		return false, nil
	}
	if q.a != nil {
		ok, err := q.authenticate("login", correct)
		if err != nil || q.lockedAt != nil {
			return false, err
		}
		if ok {
			return true, q.cfg.Lockouts.Release(q.tx.ctx, key)
		}
	}
	return false, q.recordFailure(key, row, Event{Kind: AccountLocked, Purpose: "login", Subject: "idn:sha256:" + emailHash(foldIdentifier(q.identifier()))})
}

type releaseResult struct {
	cleared, held bool
}

func (q *request) clearCounter(key LockoutSubject, notice Event) (releaseResult, error) {
	ctx := q.tx.ctx
	var row models.Lockout
	var err error
	switch q.cfg.Lockouts.(type) {
	case DatabaseLockouts, *DatabaseLockouts:
		row, err = (DatabaseLockouts{}).clear(ctx, key, q.attempts != nil)
	default:
		// Custom repositories serialize Lock and Release in this transaction.
		row, err = q.cfg.Lockouts.Lock(ctx, key, q.now)
		if err == nil {
			err = q.cfg.Lockouts.Release(ctx, key)
		}
	}
	if err != nil {
		return releaseResult{}, err
	}
	result := releaseResult{cleared: row.Attempts > 0 || row.Locked != nil, held: q.held(row.Locked)}
	if result.held {
		notice.Kind = AccountReleased
		q.record(notice)
	}
	return result, nil
}

func (q *request) clearCounters(purpose, identifier string) (releaseResult, error) {
	var result releaseResult
	if purpose == "login" && identifier != "" {
		notice := Event{Purpose: purpose, Subject: "idn:sha256:" + emailHash(foldIdentifier(identifier))}
		var err error
		result, err = q.clearCounter(q.identifierSubject(identifier), notice)
		if err != nil {
			return releaseResult{}, err
		}
	}
	if q.a != nil {
		account, err := q.clearCounter(q.accountSubject(purpose), Event{Purpose: purpose})
		if err != nil {
			return releaseResult{}, err
		}
		result.cleared = result.cleared || account.cleared
		result.held = result.held || account.held
	}
	return result, nil
}

func (q *request) release(purpose string) error {
	_, err := q.clearCounters(purpose, q.a.loginIdentifier)
	return err
}
