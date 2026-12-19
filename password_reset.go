package lukk

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"time"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/validation"
	"go.laravel.com/web"
)

// PasswordReset contains the secret from the reset link and the new password.
type PasswordReset struct {
	Email, Token, Password, PasswordConfirmation string
}

// SendResetLink intentionally returns the same result for unknown addresses,
// suppressed duplicates and notification failures.
func (s *Server) SendResetLink(ctx context.Context, caller, email string) error {
	q := &request{Server: s, caller: callerAddress(caller, s.cfg.IPv6Prefix), body: object{"email": email}}
	return q.resetPassword(ctx, false)
}

// ResetPassword consumes a reset link and applies the configured revocations.
func (s *Server) ResetPassword(ctx context.Context, caller string, in PasswordReset) error {
	q := &request{Server: s, caller: callerAddress(caller, s.cfg.IPv6Prefix), body: object{"email": in.Email, "token": in.Token, "password": in.Password, "password_confirmation": in.PasswordConfirmation}}
	return q.resetPassword(ctx, true)
}

func forgot(q *request) (*web.Response, error) { return q.resetResponse(false) }
func reset(q *request) (*web.Response, error)  { return q.resetResponse(true) }

func (q *request) resetResponse(redeem bool) (*web.Response, error) {
	err := q.resetPassword(q.r, redeem)
	if refusal, ok := err.(*AuthError); ok {
		return refusal.response(), nil
	}
	if err != nil {
		return nil, err
	}
	if redeem {
		return web.JSON(object{"status": "password-reset"}), nil
	}
	return web.JSON(object{"status": "password-reset-link-sent"}), nil
}

func (q *request) resetPassword(ctx context.Context, redeem bool) error {
	if q.extra || !q.cfg.PasswordReset {
		return errors.New("password reset is disabled")
	}
	started := time.Now()
	if err := q.consume(ctx, "password_reset:"+q.ip(), 6); err != nil {
		return err
	}
	var err error
	if redeem {
		var fields validation.Errors
		if fields, err = q.passwordErrors(ctx, "reset"); err != nil {
			return err
		}
		if len(fields) > 0 {
			err = ValidationError(fields)
		} else if err = q.preparePassword(ctx, "reset"); err == nil {
			err = q.redeemReset(ctx)
		}
	} else if !validEmail(q.email()) {
		var fields validation.Errors
		q.validateEmail(&fields)
		err = ValidationError(fields)
	} else {
		err = q.withTransaction(ctx, q.sendReset)
	}
	if !redeem || err != nil {
		time.Sleep(q.cfg.ResetTimebox - time.Since(started))
	}
	return err
}

func (q *request) sendReset() error {
	a, err := q.resetAccount()
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if a.email != q.email() {
		return nil
	}
	q.a = a
	ctx, err := q.tx.resetContext()
	if err != nil {
		return err
	}
	emailHash := digest(a.email)
	requested, err := q.cfg.ResetTokens.RequestedAt(ctx, a.id, emailHash)
	if err != nil {
		return err
	}
	if requested != nil && q.cfg.ResetThrottle > 0 && *requested > q.now-q.cfg.ResetThrottle {
		return nil
	}
	token := secret()
	record := models.Challenge{
		Kind: "reset", UserID: new(a.id), Digest: q.bucket(token),
		Created: q.now, Expires: q.now + q.cfg.ResetTTL, Payload: emailHash,
	}
	if err = q.cfg.ResetTokens.Replace(ctx, record); err != nil {
		return err
	}
	link := appendQuery(q.cfg.ResetURL, "token="+token+"&email="+url.QueryEscape(a.email))
	q.queueNotification("reset", link)
	return nil
}

func (q *request) redeemReset(ctx context.Context) error {
	bad := validationError(fieldErrors{"email": "This password reset token is invalid."})
	// Discover the owner before the transaction. An unlocked read inside it
	// could establish a MariaDB snapshot that predates a concurrent login.
	hash := q.bucket(q.field("token"))
	id, err := q.cfg.ResetTokens.Owner(q.resetWriter(q.db.Context(ctx)), hash)
	if errors.Is(err, sql.ErrNoRows) {
		return bad
	}
	if err != nil {
		return err
	}
	return q.withTransaction(ctx, func() error {
		// A host can withdraw permission after sending a link. Check that the
		// same locked account remains eligible before consuming the challenge.
		if _, custom := q.cfg.Users.(ResetUserProvider); custom {
			q.a, err = q.resetAccount()
		} else {
			q.a, err = byID(q.tx, id)
		}
		if errors.Is(err, sql.ErrNoRows) {
			return bad
		}
		if err != nil {
			return err
		}
		if q.a.id != id || q.a.email != q.email() {
			return bad
		}
		// Recheck on the writer after the account lock. A concurrent reset,
		// reissue or password change can invalidate the original lookup.
		ctx, err := q.tx.resetContext()
		if err != nil {
			return err
		}
		consumed, err := q.cfg.ResetTokens.Consume(ctx, id, hash, digest(q.a.email), q.Server.now())
		if err != nil {
			return err
		}
		if !consumed {
			return bad
		}
		return q.replacePassword("")
	})
}
