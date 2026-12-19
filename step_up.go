package lukk

import (
	"bytes"
	"context"
	"database/sql"
	"errors"

	"go.laravel.com/web"
)

// PasswordChange contains the current password and its confirmed replacement.
type PasswordChange struct {
	CurrentPassword, Password, PasswordConfirmation string
}

// ConfirmPassword returns a short-lived proof bound to this session family.
func (s *Server) ConfirmPassword(ctx context.Context, caller, access, password string) (string, error) {
	q, err := s.bearerAction(ctx, caller, access, object{"password": password})
	if err != nil {
		return "", err
	}
	return q.passwordAction(ctx, "confirm")
}

// ChangePassword verifies the current password and ends the other sessions.
func (s *Server) ChangePassword(ctx context.Context, caller, access string, in PasswordChange) error {
	q, err := s.bearerAction(ctx, caller, access, object{"current_password": in.CurrentPassword, "password": in.Password, "password_confirmation": in.PasswordConfirmation})
	if err != nil {
		return err
	}
	_, err = q.passwordAction(ctx, "password")
	return err
}

func (s *Server) bearerAction(ctx context.Context, caller, access string, body object) (*request, error) {
	c, err := s.verifyAccess(ctx, access, true)
	if err != nil {
		return nil, err
	}
	return &request{Server: s, caller: callerAddress(caller, s.cfg.IPv6Prefix), claims: c, body: body}, nil
}

func unauthenticatedError() *AuthError { return &AuthError{Status: 401, Message: "Unauthenticated."} }

// A rejected claim or failed password check can update the session or the
// lockout counters. Only storage and application failures abort these writes.
func (q *request) withSession(ctx context.Context, gate string, run func() (*AuthError, error)) error {
	if q.claims == nil {
		return unauthenticatedError()
	}
	var refusal *AuthError
	err := q.withTransaction(ctx, func() error {
		var err error
		refusal, err = q.checkAccess(gate)
		if err == nil && refusal == nil {
			refusal, err = run()
		}
		return err
	})
	if err != nil {
		return err
	}
	if refusal != nil {
		return refusal
	}
	return nil
}

func (q *request) passwordAction(ctx context.Context, op string) (string, error) {
	if op == "password" && (q.extra || q.cfg.DisableChangePassword) {
		return "", errors.New("password changes are disabled")
	}
	// Reserve before hashing. Never hold a user lock during bcrypt. The second
	// transaction rechecks the live session, account and exact credential hash.
	if err := q.withSession(ctx, AbilityAccount, func() (*AuthError, error) { return q.userLimit("confirm", 5) }); err != nil {
		return "", err
	}
	fields, err := q.passwordErrors(ctx, op)
	if err != nil {
		return "", err
	}
	if len(fields) > 0 {
		return "", ValidationError(fields)
	}
	if err := q.preparePassword(ctx, op); err != nil {
		return "", err
	}
	field := "password"
	if op == "password" {
		field = "current_password"
	}
	var proof string
	initialID := q.a.id
	recheck := q.canRecheckPassword()
	apply := func() (*AuthError, error) {
		if q.a.id != initialID {
			return unauthenticatedError(), nil
		}
		if recheck && !bytes.Equal(q.checked, q.a.password) {
			return nil, errPasswordMoved
		}
		if refusal, err := q.stepUp(field); err != nil || refusal != nil {
			return refusal, err
		}
		if op == "password" {
			return nil, q.replacePassword(q.localFamily())
		}
		var err error
		proof, err = q.confirmationToken()
		return nil, err
	}
	err = q.withSession(ctx, AbilityAccount, apply)
	if errors.Is(err, errPasswordMoved) {
		// A sign-in may have rehashed the same password. Verify the new
		// hash outside the transaction, then lock and check the session
		// again. A second change fails the exact comparison in stepUp.
		recheck = false
		q.checked = nil
		q.matchPassword(passwordChecker(ctx), q.a.password, q.field(field), false)
		err = q.withSession(ctx, AbilityAccount, apply)
	}
	if err != nil {
		// A deletion between verifying the current password and the write
		// is a failed password change. A missing subject alone isn't enough:
		// the mapping may have changed while the original account still exists.
		if q.missingPasswordOwner(op, recheck, err) {
			if _, lookup := q.cfg.Users.FindByID(q.db.Writer().Context(ctx), initialID); errors.Is(lookup, sql.ErrNoRows) {
				return "", validationError(fieldErrors{field: "The provided password is incorrect."})
			}
		}
		return "", err
	}
	return proof, nil
}

func (q *request) confirmationToken() (string, error) {
	return putChallenge(q.tx, "confirmation", &q.a.id, q.claims, q.now, q.cfg.ConfirmationTTL, nil)
}

func confirmPassword(q *request) (*web.Response, error) {
	proof, err := q.passwordAction(q.r, "confirm")
	return actionResponse(web.JSON(object{"confirmation_token": proof}), err)
}

func changePassword(q *request) (*web.Response, error) {
	_, err := q.passwordAction(q.r, "password")
	return actionResponse(web.JSON(object{"status": "password-changed"}), err)
}

// Only a complete password match can be retried after a concurrent rehash.
func (q *request) canRecheckPassword() bool { return q.hasCheckedPassword() && !q.partialMatch }

func (q *request) missingPasswordOwner(op string, recheck bool, err error) bool {
	var refusal *AuthError
	return op == "password" && recheck && q.a == nil && errors.As(err, &refusal) && refusal.Status == 401
}
