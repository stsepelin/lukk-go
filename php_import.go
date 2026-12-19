package lukk

import (
	"context"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/model"
)

// PHPSnapshot is an offline, trusted extract from one PHP guard. The host
// must select eligible accounts and supply all their authentication factors.
// Never accept it from a client or use an account-export response.
type PHPSnapshot struct {
	Guard, RPID string
	OTPWindow   int
	Users       []PHPUser
}

// PHPUser uses the original auth identifier as Subject. Dates are Unix seconds.
// PasswordHash and RecoveryHashes are the stored bcrypt or Argon2id hashes, never plaintext.
type PHPUser struct {
	Subject, Name, Email, Username string
	Verified                       *int64
	Abilities                      []string
	PasswordHash                   string `json:"-"`
	EncryptedTOTP                  string `json:"-"`
	Confirmed                      *int64
	RecoveryHashes                 []string `json:"-"`
	Passkeys                       []PHPPasskey
}

// PHPPasskey contains the encrypted Spomky record and the latest database counter.
type PHPPasskey struct {
	ID                 string
	Name               *string
	EncryptedPublicKey string `json:"-"`
	SignCount          uint32
	Created            int64
	LastUsed           *int64
}

type subjectBinder interface {
	Bind(context.Context, int64, string) error
}

// ImportPHP inserts a batch atomically. Use a separate migrated database with
// SubjectUsers. The source encrypter is needed only for TOTP and WebAuthn.
// No token, reset link, challenge or active login crosses the boundary.
func (s *Server) ImportPHP(ctx context.Context, snapshot PHPSnapshot, source *crypt.Encrypter) error {
	users, ok := s.cfg.Users.(subjectBinder)
	if !ok || s.extra || snapshot.Guard != s.cfg.Guard || snapshot.OTPWindow < 0 || snapshot.OTPWindow > 10 {
		return errors.New("PHP import requires the matching primary guard, OTP window and a subject binder")
	}
	q := request{Server: s}
	return q.withTransaction(ctx, func() error {
		for i, record := range snapshot.Users {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := q.importPHPUser(users, record, snapshot.RPID, snapshot.OTPWindow, source); err != nil {
				return fmt.Errorf("PHP account %d: %w", i+1, err)
			}
		}
		return nil
	})
}

func supportedBcrypt(hash string) bool {
	_, ok := passwordCost([]byte(hash))
	return ok
}

func (q *request) importPHPUser(users subjectBinder, r PHPUser, rp string, window int, source *crypt.Encrypter) error {
	u := models.User{Name: r.Name, Handle: secret(), Verified: r.Verified, Password: []byte(r.PasswordHash)}
	if !safeSubject.MatchString(r.Subject) || !validIdentifier(r.Name) {
		return errors.New("invalid subject or name")
	}
	if r.PasswordHash != "" && !supportedHash(r.PasswordHash) || r.PasswordHash == "" && len(r.Passkeys) == 0 {
		return errors.New("unsupported or missing password hash")
	}
	email := strings.ToLower(strings.TrimSpace(r.Email))
	username := strings.ToLower(strings.TrimSpace(r.Username))
	if email != "" {
		if !validEmail(email) {
			return errors.New("invalid email")
		}
		u.Email = &email
	} else if r.Verified != nil || q.cfg.EmailVerification || q.cfg.PasswordReset || q.cfg.Identifier == "email" && r.PasswordHash != "" {
		return errors.New("missing email")
	}
	if username != "" {
		if !validIdentifier(username) {
			return errors.New("invalid username")
		}
		u.Username = &username
	} else if q.cfg.Identifier != "email" && r.PasswordHash != "" {
		return errors.New("missing login identifier")
	}
	var err error
	if u.Scope, err = scope(r.Abilities); err != nil {
		// Keep snapshot values out of the import report.
		return errors.New("invalid ability")
	}
	if len(r.Passkeys) > 0 {
		if q.wa == nil || source == nil || rp == "" || rp != q.cfg.RPID || len(r.Subject) > 43 {
			return errors.New("incompatible passkey configuration or handle")
		}
		u.Handle = r.Subject
	}
	if r.EncryptedTOTP != "" {
		if source == nil || !q.cfg.TwoFactor || len(r.RecoveryHashes) > 100 {
			return errors.New("incompatible two-factor configuration")
		}
		seed, err := source.DecryptString(r.EncryptedTOTP)
		if err != nil {
			return errors.New("cannot decrypt TOTP secret")
		}
		raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(seed)
		if err != nil {
			return errors.New("unsupported TOTP secret")
		}
		if len(raw) != 20 || len(seed) != 32 {
			return errors.New("unsupported TOTP secret")
		}
		for _, hash := range r.RecoveryHashes {
			if !supportedHash(hash) {
				return errors.New("unsupported recovery hash")
			}
		}
		u.TOTP = q.sealImportedFactor(seed, r.RecoveryHashes, u.Handle)
		u.Confirmed = r.Confirmed
		// The PHP cache may already have accepted any step in its drift window.
		last := q.now/30 + int64(max(q.cfg.OTPWindow, window))
		u.LastStep = &last
	} else if r.Confirmed != nil || len(r.RecoveryHashes) > 0 {
		return errors.New("missing TOTP secret")
	}
	ctx := q.tx.ctx
	if err = model.Create(ctx, &u); err != nil {
		return importFailure(err)
	}
	if err = users.Bind(ctx, u.ID, r.Subject); err != nil {
		return importFailure(err)
	}
	q.a, err = byID(q.tx, u.ID)
	if err != nil || q.a.subject != r.Subject || q.a.handle != u.Handle {
		return errors.New("inconsistent imported identity")
	}
	for _, hash := range r.RecoveryHashes {
		if _, err = q.tx.Exec("INSERT INTO lukk_recovery(user_id,digest) VALUES(?,?)", u.ID, phpRecoveryDigest(u.Handle, hash)); err != nil {
			return importFailure(err)
		}
	}
	for _, key := range r.Passkeys {
		if err = q.importPasskey(key, source); err != nil {
			return err
		}
	}
	return nil
}

// Driver messages can contain complete conflicting rows, including secrets.
func importFailure(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if db.IsUniqueViolation(err) {
		return errors.New("duplicate PHP record or existing identity")
	}
	return errors.New("could not store imported record")
}
