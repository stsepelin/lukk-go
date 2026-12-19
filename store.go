package lukk

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"

	"github.com/stsepelin/lukk-go/models"

	"go.laravel.com/str"
)

func secret() string {
	var buf [32]byte
	rand.Read(buf[:])
	return base64.RawURLEncoding.EncodeToString(buf[:])
}

func digest(value string) []byte {
	sum := sha256.Sum256([]byte(value))
	return sum[:]
}

type account struct {
	id                                            int64
	subject, email, username, name, handle, scope string
	loginIdentifier                               string
	password, totp                                []byte
	verified                                      bool
	confirmed, lastStep                           *int64
}

func byID(tx *repository, id int64) (*account, error) {
	u, err := tx.server.cfg.Users.FindByID(tx.ctx, id)
	if err != nil {
		return nil, err
	}
	if u.ID != id {
		return nil, sql.ErrNoRows
	}
	return accountFromUser(tx, u)
}

func bySubject(tx *repository, subject string) (*account, error) {
	if !safeSubject.MatchString(subject) {
		return nil, sql.ErrNoRows
	}
	id, err := tx.server.cfg.Users.ResolveSubject(tx.ctx, subject)
	if err != nil {
		return nil, err
	}
	a, err := byID(tx, id)
	if err != nil {
		return nil, err
	}
	if a.subject != subject {
		return nil, sql.ErrNoRows
	}
	return a, nil
}

func byIdentifier(tx *repository, field, value string) (*account, error) {
	u, err := tx.server.cfg.Users.FindByIdentifier(tx.ctx, field, value)
	if err != nil {
		return nil, err
	}
	return accountFromUser(tx, u)
}

func accountFromUser(tx *repository, u models.User) (*account, error) {
	subject, err := tx.server.subjectFor(tx.ctx, u.ID)
	if err != nil {
		return nil, err
	}
	a := &account{id: u.ID, subject: subject, name: u.Name, handle: u.Handle, scope: u.Scope, password: u.Password, totp: u.TOTP, verified: u.HasVerifiedEmail(), confirmed: u.Confirmed, lastStep: u.LastStep}
	if u.Email != nil {
		a.email = *u.Email
	}
	if u.Username != nil {
		a.username = *u.Username
	}
	a.loginIdentifier = a.email
	if tx.server.cfg.Identifier != "email" {
		a.loginIdentifier = a.username
	}
	return a, nil
}

type family = models.Family

type challenge struct {
	userID   *int64
	family   *string
	external []byte
	payload  []byte
	expires  int64
}

// A pre-authentication challenge has no session. A co-issued bearer
// without fid still has a binding, scoped by guard and account.
func (s *Server) challengeBinding(c *claims) (*string, []byte) {
	if c == nil {
		return nil, nil
	}
	if c.external {
		return nil, s.familyDigest(c.Family)
	}
	return &c.Family, nil
}

func (c challenge) matches(s *Server, uid int64, session *claims) bool {
	if c.userID == nil || *c.userID != uid || session == nil {
		return false
	}
	local, external := s.challengeBinding(session)
	if local != nil {
		return c.family != nil && *c.family == *local && c.external == nil
	}
	return c.family == nil && bytes.Equal(c.external, external)
}

func putChallenge(tx *repository, kind string, uid *int64, session *claims, now, ttl int64, data []byte) (string, error) {
	token := secret()
	if kind == "passkey" || kind == "step-up" {
		token = str.UUID()
	}
	return token, storeChallenge(tx, token, kind, uid, session, now, ttl, data)
}

func storeChallenge(tx *repository, token, kind string, uid *int64, session *claims, now, ttl int64, data []byte) error {
	// PHP signs OTP and confirmation challenges as JWTs. Include the same
	// verifier tolerance in their persisted expiry, including during pruning.
	if kind == "otp" || kind == "confirmation" {
		ttl += tx.server.cfg.Leeway
	}
	local, binding := tx.server.challengeBinding(session)
	_, err := tx.Exec("INSERT INTO lukk_challenges(digest,kind,user_id,family,external_binding,created,expires,payload) VALUES(?,?,?,?,?,?,?,?)", tx.server.bucket(token), kind, uid, local, binding, now, now+ttl, data)
	return err
}

func getChallenge(tx *repository, kind, token string, now int64, consume bool) (challenge, error) {
	var c challenge
	const fields = "user_id,family,external_binding,payload,expires"
	const where = " FROM lukk_challenges WHERE kind=? AND digest=? AND expires>?"
	err := tx.locked("SELECT "+fields+where, kind, tx.server.bucket(token), now).Scan(&c.userID, &c.family, &c.external, &c.payload, &c.expires)
	// The SQL predicate uses the time before waiting for a row lock.
	if err == nil && c.expires <= tx.server.now().Unix() {
		return challenge{}, sql.ErrNoRows
	}
	if err == nil && consume {
		err = tx.deleteOne("DELETE"+where, kind, tx.server.bucket(token), now)
	}
	return c, err
}

// withAccount resolves and locks an account on the same connection as its action.
func (q *request) withAccount(ctx context.Context, id int64, subject string, run func() error) error {
	return q.withTransaction(ctx, func() error {
		var err error
		if id != 0 {
			q.a, err = byID(q.tx, id)
		} else {
			q.a, err = bySubject(q.tx, subject)
		}
		if err != nil {
			return err
		}
		return run()
	})
}

// SetAbilities replaces the subject's grant. Derived sessions pick it up at
// the next mint, while pinned sessions retain their original scope.
func (s *Server) SetAbilities(ctx context.Context, userID int64, grants []string) error {
	return s.setAbilities(ctx, userID, "", grants)
}

// SetAbilitiesForSubject changes the derived grant for a public identity.
func (s *Server) SetAbilitiesForSubject(ctx context.Context, subject string, grants []string) error {
	return s.setAbilities(ctx, 0, subject, grants)
}

func (s *Server) setAbilities(ctx context.Context, userID int64, subject string, grants []string) error {
	if !s.cfg.Abilities {
		return errors.New("abilities are disabled")
	}
	value, err := scope(grants)
	if err != nil {
		return err
	}
	q := request{Server: s}
	return q.withAccount(ctx, userID, subject, func() error {
		_, err := q.tx.Exec("UPDATE lukk_users SET scope=? WHERE id=?", value, q.a.id)
		return err
	})
}

// A recycled numeric ID must not inherit another account's recovery proof.
func (a *account) sameOwner(id int64, handle string) bool {
	return a.id == id && a.handle == handle
}
