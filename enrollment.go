package lukk

import (
	"context"
	"errors"

	"go.laravel.com/validation"
	"go.laravel.com/web"
)

// Enrollment contains the provisioning URI and single-use codes. Display
// these values once and do not log them.
type Enrollment struct {
	URI           string   `json:"otpauth_uri"`
	RecoveryCodes []string `json:"recovery_codes"`
}

// These actions operate on an already authorized public subject. The HTTP
// routes additionally require the account grant and a session-bound proof.
func (q *request) withFactor(ctx context.Context, subject string, run func() error) error {
	if q.extra || !q.cfg.TwoFactor {
		return errors.New("two-factor enrollment is disabled")
	}
	return q.withAccount(ctx, 0, subject, run)
}

// EnableTwoFactor begins enrollment for an authorized subject.
func (s *Server) EnableTwoFactor(ctx context.Context, subject string) (Enrollment, error) {
	q := request{Server: s}
	var result Enrollment
	err := q.withFactor(ctx, subject, func() error {
		var err error
		result, err = q.enableFactor()
		return err
	})
	if err != nil {
		return Enrollment{}, err
	}
	return result, nil
}

// ConfirmTwoFactor activates a pending enrollment after checking its code.
func (s *Server) ConfirmTwoFactor(ctx context.Context, subject, caller, code string) error {
	q := request{Server: s, caller: callerAddress(caller, s.cfg.IPv6Prefix)}
	if err := q.consume(ctx, "otp:"+q.ip(), 5); err != nil {
		return err
	}
	return q.withFactor(ctx, subject, func() error { return q.confirmFactor(code) })
}

// DisableTwoFactor removes enrollment, returning whether it was confirmed.
// Pass the caller's trusted family ID to keep that session, or "" to revoke all.
func (s *Server) DisableTwoFactor(ctx context.Context, subject, except string) (bool, error) {
	q := request{Server: s}
	confirmed := false
	err := q.withFactor(ctx, subject, func() error {
		confirmed = len(q.a.totp) > 0 && q.a.confirmed != nil
		return q.disableFactor(except)
	})
	return confirmed && err == nil, err
}

// RegenerateRecoveryCodes replaces all recovery codes for an authorized subject.
func (s *Server) RegenerateRecoveryCodes(ctx context.Context, subject string) ([]string, error) {
	return s.replaceRecoveryCodes(ctx, subject, s.cfg.RecoveryCodes, true)
}

// GenerateRecoveryCodes is a trusted storage operation. It does not activate
// a factor or announce a replacement. Use RegenerateRecoveryCodes for users.
func (s *Server) GenerateRecoveryCodes(ctx context.Context, subject string, count int) ([]string, error) {
	return s.replaceRecoveryCodes(ctx, subject, count, false)
}

func (s *Server) replaceRecoveryCodes(ctx context.Context, subject string, count int, requireEnrollment bool) ([]string, error) {
	q := request{Server: s}
	var codes []string
	err := q.withFactor(ctx, subject, func() error {
		var err error
		codes, err = q.replaceCodes(count, requireEnrollment)
		return err
	})
	if err != nil {
		return nil, err
	}
	return codes, nil
}

func factorConflict(field, msg string) *AuthError {
	return &AuthError{Status: 409, Message: msg, Fields: fieldErrors{field: msg}}
}

// A half-disabled account can retain a confirmation timestamp after its
// seed is cleared. A present but unreadable seed still requires recovery.
func (a *account) factorEnabled() bool {
	return a.totp != nil && a.confirmed != nil
}

func (q *request) enableFactor() (Enrollment, error) {
	if q.a.factorEnabled() {
		return Enrollment{}, factorConflict("two_factor", "Two-factor authentication is already enabled. Disable it first to enrol again.")
	}
	holder := q.a.email
	if holder == "" {
		holder = q.a.subject
	}
	key, uri, err := q.cfg.OTP.Generate(q.cfg.OTPIssuer, holder)
	if err != nil {
		return Enrollment{}, err
	}
	if key == "" || uri == "" {
		return Enrollment{}, errors.New("incomplete two-factor provisioning data")
	}
	encrypted := q.box.Seal(nil, nil, []byte(key), []byte(q.a.handle))
	if _, err = q.tx.Exec("UPDATE lukk_users SET totp=?,confirmed=NULL,last_step=NULL WHERE id=?", encrypted, q.a.id); err != nil {
		return Enrollment{}, err
	}
	codes, err := q.recoveryCodes(q.cfg.RecoveryCodes)
	return Enrollment{URI: uri, RecoveryCodes: codes}, err
}

func (q *request) confirmFactor(code string) error {
	if q.a.factorEnabled() {
		return factorConflict("code", "Two-factor authentication is already enabled.")
	}
	ok, err := q.checkCode(code)
	if err != nil {
		return err
	}
	if !ok {
		return validationError(fieldErrors{"code": "The provided two-factor code was invalid."})
	}
	q.record(Event{Kind: TwoFactorAuthenticationConfirmed})
	_, err = q.tx.Exec("UPDATE lukk_users SET confirmed=? WHERE id=?", q.now, q.a.id)
	return err
}

func (q *request) disableFactor(except string) error {
	if _, err := q.tx.Exec("UPDATE lukk_users SET confirmed=NULL,totp=NULL,last_step=NULL WHERE id=?", q.a.id); err != nil {
		return err
	}
	if _, err := q.tx.Exec("DELETE FROM lukk_recovery WHERE user_id=?", q.a.id); err != nil {
		return err
	}
	if _, err := q.tx.Exec("DELETE FROM lukk_challenges WHERE user_id=? AND kind='otp'", q.a.id); err != nil {
		return err
	}
	if len(q.a.totp) == 0 {
		return nil
	}
	q.record(Event{Kind: TwoFactorAuthenticationDisabled})
	if q.a.confirmed == nil {
		return nil
	}
	return q.revokeFamilies(except)
}

func (q *request) replaceCodes(count int, requireEnrollment bool) ([]string, error) {
	seed, hashes, err := q.openFactor(q.a)
	// Pending enrollments must still be confirmable. Confirmed accounts
	// can use recovery codes even after the encryption key changes.
	if requireEnrollment && (len(q.a.totp) == 0 || q.a.confirmed == nil && err != nil) {
		return nil, factorConflict("two_factor", "Two-factor authentication is not enabled.")
	}
	if len(hashes) > 0 {
		sealed := q.box.Seal(nil, nil, []byte(seed), []byte(q.a.handle))
		if _, err = q.tx.Exec("UPDATE lukk_users SET totp=? WHERE id=?", sealed, q.a.id); err != nil {
			return nil, err
		}
	}
	codes, err := q.recoveryCodes(count)
	if err == nil && requireEnrollment {
		q.record(Event{Kind: RecoveryCodesGenerated})
	}
	return codes, err
}

func enableTOTP(q *request) (*web.Response, error) {
	result, err := q.enableFactor()
	return actionResponse(web.JSON(result), err)
}

func confirmTOTP(q *request) (*web.Response, error) {
	var fields validation.Errors
	if required(&fields, "code", q.body["code"]) {
		stringInput(&fields, "code", q.body["code"], 0)
	}
	if len(fields) != 0 {
		return ValidationError(fields).response(), nil
	}
	return actionResponse(web.NoContent(), q.confirmFactor(q.field("code")))
}

func disableTOTP(q *request) (*web.Response, error) {
	return web.NoContent(), q.disableFactor(q.localFamily())
}

// RecoveryCodeCount never includes recovery secrets.
type RecoveryCodeCount struct {
	Remaining int `json:"remaining"`
	Total     int `json:"total"`
}

// CountRecoveryCodes checks the bearer and account grant before returning counts.
func (s *Server) CountRecoveryCodes(ctx context.Context, access string) (RecoveryCodeCount, error) {
	if s.extra || !s.cfg.TwoFactor {
		return RecoveryCodeCount{}, errors.New("two-factor enrollment is disabled")
	}
	q, err := s.bearerAction(ctx, "", access, nil)
	if err != nil {
		return RecoveryCodeCount{}, err
	}
	var counts RecoveryCodeCount
	err = q.withSession(ctx, AbilityAccount, func() (*AuthError, error) {
		var err error
		counts, err = q.recoveryCounts()
		return nil, err
	})
	if err != nil {
		return RecoveryCodeCount{}, err
	}
	return counts, nil
}

func (q *request) recoveryCounts() (RecoveryCodeCount, error) {
	counts := RecoveryCodeCount{Total: q.cfg.RecoveryCodes}
	err := q.tx.QueryRow(remainingRecoverySQL, q.a.id).Scan(&counts.Remaining)
	return counts, err
}

func recoveryCount(q *request) (*web.Response, error) {
	counts, err := q.recoveryCounts()
	return web.JSON(counts), err
}

func regenerate(q *request) (*web.Response, error) {
	codes, err := q.replaceCodes(q.cfg.RecoveryCodes, true)
	return actionResponse(web.JSON(object{"recovery_codes": codes}), err)
}
