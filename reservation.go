package lukk

import (
	"context"
	"database/sql"
	"errors"

	"github.com/stsepelin/lukk-go/models"
)

// ReservesLockoutAttempts is an optional repository extension. StoreAttempt
// persists the supplied locked counter before verification or on its verdict.
// Implementations without it use the original failure-only counter.
type ReservesLockoutAttempts interface {
	LockoutRepository
	StoreAttempt(context.Context, LockoutSubject, models.Lockout) error
}

type reservation struct {
	key    LockoutSubject
	notice Event
}

// Reserve both counters in one short transaction. No database lock is held
// during bcrypt or a custom authenticator. The last allowed attempt may still
// succeed without a transient lock or a misleading AccountLocked event.
func (q *request) reserveLogin(ctx context.Context) error {
	store, ok := q.cfg.Lockouts.(ReservesLockoutAttempts)
	if !ok || q.cfg.LockoutAttempts == 0 || q.identifier() == "" {
		return nil
	}
	return q.withTransaction(ctx, func() error {
		var err error
		q.a, err = q.loginAccount()
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		q.attempts = []reservation{{q.identifierSubject(q.identifier()), Event{Kind: AccountLocked, Purpose: "login", Subject: "idn:sha256:" + emailHash(foldIdentifier(q.identifier()))}}}
		if q.a != nil {
			q.attempts = append(q.attempts, reservation{q.accountSubject("login"), Event{Kind: AccountLocked, Purpose: "login"}})
		}
		return q.reserveAttempts(store)
	})
}

// Lock the relevant counters in order before changing any of them. A
// login reserves its identifier and account. A TOTP check reserves only
// the account and spends that reservation inside the factor transaction.
func (q *request) reserveAttempts(store ReservesLockoutAttempts) error {
	rows := make([]models.Lockout, len(q.attempts))
	for i, attempt := range q.attempts {
		row, err := store.Lock(q.tx.ctx, attempt.key, q.now)
		if err != nil {
			return err
		}
		if q.held(row.Locked) {
			q.lockedAt = row.Locked
			return nil
		}
		rows[i] = row
	}
	for i, attempt := range q.attempts {
		row := rows[i]
		if row.Locked != nil {
			row.Attempts = 0
			row.Locked = nil
		}
		if row.Attempts == 0 {
			row.FirstFailed = &q.now
		}
		row.Attempts++
		row.LastFailed = q.now
		if row.Attempts > q.cfg.LockoutAttempts {
			// A previous attempt has not reported its outcome. Start the
			// release timer even if its process never comes back.
			row.Locked = &q.now
			q.lockedAt = row.Locked
			q.record(attempt.notice)
		}
		if err := store.StoreAttempt(q.tx.ctx, attempt.key, row); err != nil {
			return err
		}
	}
	return nil
}

func (q *request) finishLogin(correct bool) error {
	store := q.cfg.Lockouts.(ReservesLockoutAttempts)
	for _, attempt := range q.attempts {
		if attempt.key.UserID != 0 && (q.a == nil || q.a.id != attempt.key.UserID) {
			continue
		}
		if correct {
			if _, err := q.clearCounter(attempt.key, attempt.notice); err != nil {
				return err
			}
			continue
		}
		row, err := store.Lock(q.tx.ctx, attempt.key, q.now)
		if err != nil {
			return err
		}
		if row.Locked == nil && row.Attempts >= q.cfg.LockoutAttempts {
			row.Locked = &q.now
			if err := store.StoreAttempt(q.tx.ctx, attempt.key, row); err != nil {
				return err
			}
			q.record(attempt.notice)
		}
	}
	return nil
}
