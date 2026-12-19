package lukk

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"errors"
	"log/slog"
	"strings"
	"time"

	"go.laravel.com/str"
	"go.laravel.com/web"
)

func (q *request) recoveryCodes(count int) ([]string, error) {
	if _, err := q.tx.Exec("DELETE FROM lukk_recovery WHERE user_id=?", q.a.id); err != nil {
		return nil, err
	}
	codes := make([]string, recoverySetSize(count))
	for i := range codes {
		// Match PHP's two groups of ten independent alphanumeric characters.
		// Previously issued codes remain valid until spent or replaced.
		codes[i] = str.Random(10) + "-" + str.Random(10)
		if _, err := q.tx.Exec("INSERT INTO lukk_recovery VALUES(?,?)", q.a.id, digest(q.a.handle+codes[i])); err != nil {
			return nil, err
		}
	}
	return codes, nil
}

func (q *request) checkCode(code string) (bool, error) {
	a := q.a
	if len(a.totp) == 0 || code == "" {
		return false, nil
	}
	key, _, err := q.openFactor(a)
	if err != nil || len(key) == 0 {
		// A rotated key must not turn a rejected code into an internal error.
		// Recovery codes remain usable without decrypting the TOTP secret.
		return false, nil
	}
	// A monotonic counter stops replay even across different challenges
	// and concurrent connections. Check the current step and its neighbors.
	steps := []int64{0}
	for i := int64(1); i <= int64(q.cfg.OTPWindow); i++ {
		steps = append(steps, -i, i)
	}
	current := q.Server.now().Unix() / 30
	for _, delta := range steps {
		step := current + delta
		if a.lastStep != nil && step <= *a.lastStep {
			continue
		}
		valid, err := q.cfg.OTP.Validate(key, code, time.Unix(step*30, 0))
		if err != nil {
			slog.ErrorContext(q.tx.ctx, "Lukk could not verify the stored TOTP seed")
			return false, nil
		}
		if valid {
			// Different counters can produce identical digits. Refuse a
			// match shared with a consumed step whose validity overlaps this
			// one. The one-step skew cap bounds this to two extra checks.
			for prev := step - 2*int64(q.cfg.OTPWindow); a.lastStep != nil && prev <= *a.lastStep; prev++ {
				repeated, err := q.cfg.OTP.Validate(key, code, time.Unix(prev*30, 0))
				if err != nil || repeated {
					return false, nil
				}
			}
			_, err = q.tx.Exec("UPDATE lukk_users SET last_step=? WHERE id=?", step, a.id)
			return true, err
		}
	}
	return false, nil
}

// Challenge accepts exactly one second factor for a pending login.
type Challenge struct{ Token, Code, RecoveryCode string }

func (s *Server) challengeRequest(caller string, in Challenge) *request {
	return &request{Server: s, caller: callerAddress(caller, s.cfg.IPv6Prefix), body: object{
		"challenge_token": in.Token, "code": in.Code, "recovery_code": in.RecoveryCode,
	}}
}

// CompleteChallenge exchanges a pending challenge for a session, once.
func (s *Server) CompleteChallenge(ctx context.Context, caller string, in Challenge) (TokenPair, error) {
	result, err := s.challengeRequest(caller, in).completeChallenge(ctx)
	if err != nil {
		return TokenPair{}, err
	}
	return *result.Pair, nil
}

// VerifyTwoFactorChallenge consumes a pending login challenge and returns
// its owner without starting a session. Use CompleteChallenge for sign-in.
func (s *Server) VerifyTwoFactorChallenge(ctx context.Context, caller string, in Challenge) (*Principal, error) {
	return s.challengeRequest(caller, in).verifyFactorOnly(ctx, "")
}

// ChallengeTwoFactor checks a factor for a subject already authenticated by
// the host. Never accept a subject from an unauthenticated request. This
// action issues no session and consumes no pending login challenge.
func (s *Server) ChallengeTwoFactor(ctx context.Context, subject, caller, code, recoveryCode string) (*Principal, error) {
	if subject == "" {
		return nil, invalidFactor()
	}
	return s.challengeRequest(caller, Challenge{Code: code, RecoveryCode: recoveryCode}).verifyFactorOnly(ctx, subject)
}

func (q *request) verifyFactorOnly(ctx context.Context, subject string) (*Principal, error) {
	prepared, err := q.prepareFactor(ctx, subject)
	if err != nil {
		return nil, err
	}
	var refusal *AuthError
	err = q.withTransaction(ctx, func() error {
		var err error
		_, refusal, err = q.verifyFactor(subject, prepared)
		return err
	})
	if err != nil {
		return nil, err
	}
	if refusal != nil {
		return nil, refusal
	}
	p := q.identity()
	return &p, nil
}

func challengeLogin(q *request) (*web.Response, error) {
	return q.loginResponse(q.completeChallenge(q.r))
}

func (q *request) completeChallenge(ctx context.Context) (LoginResult, error) {
	prepared, err := q.prepareFactor(ctx, "")
	if err != nil {
		return LoginResult{}, err
	}
	return q.completeLogin(ctx, func() (LoginResult, *AuthError, error) {
		amr, refusal, err := q.verifyFactor("", prepared)
		if err != nil || refusal != nil {
			return LoginResult{}, refusal, err
		}
		// A host provider can change verification state independently
		// of the local account lock while a factor is being checked.
		if q.cfg.BlockUnverified && q.verifiesEmail() {
			current, err := byID(q.tx, q.a.id)
			if errors.Is(err, sql.ErrNoRows) || err == nil && (current.handle != q.a.handle || current.subject != q.a.subject || !hmac.Equal(current.password, q.a.password)) {
				return LoginResult{}, invalidFactorChallenge(), nil
			}
			if err != nil {
				return LoginResult{}, nil, err
			}
			if !current.verified {
				return LoginResult{}, unverifiedError(), nil
			}
			q.a = current
		}
		pair, err := q.start(amr, nil)
		return LoginResult{Pair: &pair}, nil, err
	})
}

func (q *request) prepareFactor(ctx context.Context, subject string) (recoveryCheck, error) {
	if !q.EnforcesTwoFactor() {
		return recoveryCheck{}, errors.New("two-factor authentication is disabled")
	}
	if err := q.consume(ctx, "otp:"+q.ip(), 5); err != nil {
		return recoveryCheck{}, err
	}
	if fields := q.validateChallenge(subject == ""); len(fields) > 0 {
		return recoveryCheck{}, ValidationError(fields)
	}
	// A scalar subquery can pin MariaDB's snapshot before it acquires
	// the account lock. Read the owner hint on the writer beforehand,
	// then verify it under both locks in each factor transaction.
	if subject == "" {
		err := q.row(ctx, "SELECT user_id FROM lukk_challenges WHERE digest=? AND kind='otp' AND user_id IS NOT NULL AND expires>?", q.bucket(q.field("challenge_token")), q.now).Scan(&q.otpOwner)
		if errors.Is(err, sql.ErrNoRows) {
			return recoveryCheck{}, invalidFactorChallenge()
		}
		if err != nil {
			return recoveryCheck{}, err
		}
	}
	return q.prepareRecovery(ctx, subject, q.field("recovery_code"))
}

// The random challenge is known to the client but stored only as a digest.
// Use it as a per-challenge HMAC key so neither the password hash nor a
// reusable fingerprint is exposed. Signing and TOTP key rotations are independent.
func (a *account) factorBinding(token, amr string) []byte {
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte("lukk.otp.v1\x00" + amr + "\x00" + a.handle + "\x00"))
	mac.Write(a.password)
	return mac.Sum(nil)
}

// Resolve under the user lock before checking any code. The host can replace
// credentials outside Lukk without clearing the outstanding challenges.
func (q *request) factorAccount(subject string) (*account, string, error) {
	if subject != "" {
		a, err := bySubject(q.tx, subject)
		return a, "", err
	}
	token := q.field("challenge_token")
	// Match password changes and erasure by locking the user first.
	var id int64
	if err := q.tx.locked("SELECT id FROM lukk_users WHERE id=?", q.otpOwner).Scan(&id); err != nil {
		return nil, "", err
	}
	c, err := getChallenge(q.tx, "otp", token, q.now, false)
	if err != nil {
		return nil, "", err
	}
	if c.userID == nil || *c.userID != id {
		return nil, "", sql.ErrNoRows
	}
	a, err := byID(q.tx, *c.userID)
	if err != nil {
		return nil, "", err
	}
	for _, first := range []string{passwordMethod, passkeyMethods(false)} {
		if hmac.Equal(c.payload, a.factorBinding(token, first)) {
			return a, strings.Join(withOneTimePassword(strings.Fields(first)), " "), nil
		}
	}
	return nil, "", sql.ErrNoRows
}

func invalidFactorChallenge() *AuthError {
	return validationError(fieldErrors{"challenge_token": "The two-factor challenge is invalid or has expired."})
}

func invalidFactor() *AuthError {
	return validationError(fieldErrors{"code": "The provided two-factor code was invalid."})
}

func (q *request) verifyFactor(subject string, prepared recoveryCheck) (string, *AuthError, error) {
	bad := invalidFactor()
	a, amr, err := q.factorAccount(subject)
	if errors.Is(err, sql.ErrNoRows) {
		if subject != "" {
			return "", bad, nil
		}
		return "", invalidFactorChallenge(), nil
	}
	if err != nil {
		return "", nil, err
	}
	q.a = a
	if q.cfg.BlockUnverified && q.verifiesEmail() && !q.a.verified {
		return "", unverifiedError(), nil
	}
	if !q.a.factorEnabled() {
		return "", bad, nil
	}
	recovery := q.field("recovery_code")
	recoveryOnly := recovery != "" && q.field("code") == ""
	// Check the counter before touching the monotonic TOTP step. A refused
	// attempt must not consume a valid code or call a custom verifier.
	if !recoveryOnly && q.cfg.LockoutAttempts > 0 {
		row, err := q.cfg.Lockouts.Find(q.tx.ctx, q.accountSubject("two_factor"))
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return "", nil, err
		}
		if err == nil && q.held(row.Locked) {
			q.lockedAt = row.Locked
			return "", q.lockedError("code"), nil
		}
	}
	// Account throttle is independent of IP and of the number of challenges.
	if prepared.id != 0 && (prepared.id != q.a.id || prepared.handle != q.a.handle) {
		return "", bad, nil
	}
	if prepared.id == 0 {
		key := "otp-account:" + q.a.handle
		until, err := q.reserveLimit(q.tx, key, 5, 1)
		if err != nil {
			return "", nil, err
		}
		if until > 0 {
			return "", q.rateError(key, until), nil
		}
	}
	var ok bool

	if recoveryOnly {
		ok, err = q.spendRecovery(recovery, prepared.match)
	} else {
		if store, ok := q.cfg.Lockouts.(ReservesLockoutAttempts); ok && q.cfg.LockoutAttempts > 0 {
			q.attempts = []reservation{{q.accountSubject("two_factor"), Event{Kind: AccountLocked, Purpose: "two_factor"}}}
			if err := q.reserveAttempts(store); err != nil {
				return "", nil, err
			}
			if q.lockedAt != nil {
				return "", q.lockedError("code"), nil
			}
		}
		ok, err = q.checkCode(q.field("code"))
	}
	if err != nil {
		return "", nil, err
	}
	// Recovery codes are the way out of a TOTP lock. An invalid recovery
	// attempt must not lock the account.
	if recoveryOnly && ok {
		counts, err := q.recoveryCounts()
		if err != nil {
			return "", nil, err
		}
		q.record(Event{Kind: RecoveryCodeUsed, Remaining: counts.Remaining})
		if err := q.release("two_factor"); err != nil {
			return "", nil, err
		}
	} else if q.attempts != nil {
		err = q.finishLogin(ok)
	} else if !recoveryOnly {
		ok, err = q.authenticate("two_factor", ok)
	}
	if err != nil || !ok {
		if q.lockedAt != nil {
			bad = q.lockedError("code")
		}
		return "", bad, err
	}
	if _, err = q.tx.Exec("DELETE FROM lukk_limits WHERE bucket=?", q.bucket("otp-account:"+q.a.handle)); err != nil {
		return "", nil, err
	}
	if subject == "" {
		if _, err = getChallenge(q.tx, "otp", q.field("challenge_token"), q.now, true); err != nil {
			// A slow verifier may cross the deadline. Roll back the spent
			// factor and report the same refusal as an expired initial read.
			if errors.Is(err, sql.ErrNoRows) {
				return "", nil, invalidFactorChallenge()
			}
			return "", nil, err
		}
	}
	return amr, nil, nil
}
