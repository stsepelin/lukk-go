package lukk

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/url"
	"strings"

	"go.laravel.com/auth"
	"go.laravel.com/web"
)

// SendEmailVerification resends the signed link for an unverified session.
func (s *Server) SendEmailVerification(ctx context.Context, caller, access string) error {
	q, err := s.bearerAction(ctx, caller, access, nil)
	if err != nil {
		return err
	}
	return q.sendVerification(ctx)
}

func (q *request) sendVerification(ctx context.Context) error {
	if q.extra || !q.cfg.EmailVerification {
		return errors.New("email verification is disabled")
	}
	return q.withSession(ctx, signed, func() (*AuthError, error) {
		if refusal, err := q.userLimit("email", 6); err != nil || refusal != nil {
			return refusal, err
		}
		if !q.verifiesEmail() || q.a.verified {
			return nil, nil
		}
		return nil, q.notifyVerification()
	})
}

// Laravel uses SHA-1 only as an address fingerprint inside the HMAC-signed URL.
func verificationHash(email string) string {
	sum := sha1.Sum([]byte(email))
	return hex.EncodeToString(sum[:])
}

// VerifyEmail accepts the signed verification URL or its request URI.
// The subject and address digest are taken only from the signed path.
func (s *Server) VerifyEmail(ctx context.Context, caller string, link *url.URL) error {
	q := request{Server: s, caller: callerAddress(caller, s.cfg.IPv6Prefix)}
	return q.verifyEmail(ctx, link)
}

func (q *request) verifyEmail(ctx context.Context, link *url.URL) error {
	if q.extra || !q.cfg.EmailVerification {
		return errors.New("email verification is disabled")
	}
	if link == nil || q.links.Verify(link) != nil || !link.Query().Has("expires") {
		return &AuthError{Status: 403, Message: "Invalid signature."}
	}
	if err := q.consume(ctx, "email:ip:"+q.ip(), 6); err != nil {
		return err
	}
	bad := &AuthError{Status: 403, Message: "This action is unauthorized."}
	root, _ := url.Parse(q.cfg.AuthURL)
	prefix := strings.TrimRight(root.EscapedPath(), "/") + "/email/verify/"
	path, ok := strings.CutPrefix(link.EscapedPath(), prefix)
	if !ok {
		return bad
	}
	subject, digest, ok := strings.Cut(path, "/")
	if !ok {
		return bad
	}
	return q.withTransaction(ctx, func() error {
		a, err := bySubject(q.tx, subject)
		if errors.Is(err, sql.ErrNoRows) {
			return bad
		}
		if err != nil {
			return err
		}
		// Honor previously signed Go links until they expire.
		matches := hmac.Equal([]byte(verificationHash(a.email)), []byte(digest)) ||
			hmac.Equal([]byte(emailHash(a.email)), []byte(digest))
		if !q.verifiesEmail() || !matches {
			return bad
		}
		if a.verified {
			return nil
		}
		if host, ok := q.cfg.Users.(hostAccounts); ok {
			err = host.verifyHost(q.tx.ctx, a.subject, a.email)
		} else {
			_, err = q.tx.Exec("UPDATE lukk_users SET verified=? WHERE id=?", q.now, a.id)
		}
		if err != nil {
			return err
		}
		a.verified = true
		q.a = a
		q.frameworkEvents = append(q.frameworkEvents, auth.EmailVerified[Principal]{User: q.identity()})
		return nil
	})
}

func sendVerification(q *request) (*web.Response, error) {
	err := q.sendVerification(q.r)
	return actionResponse(web.JSON(object{"status": "verification-link-sent"}).WithStatus(202), err)
}

func verifyEmail(q *request) (*web.Response, error) {
	if err := q.verifyEmail(q.r, q.r.URL); err != nil {
		return actionResponse(nil, err)
	}
	return q.verificationResponse(), nil
}

func (q *request) verificationResponse() *web.Response {
	if q.cfg.VerifiedURL != "" && !q.r.WantsJSON() {
		return web.NoContent().WithStatus(302).WithHeader("Location", appendQuery(q.cfg.VerifiedURL, "verified=1")).WithHeader("Referrer-Policy", "no-referrer")
	}
	return web.NoContent()
}
