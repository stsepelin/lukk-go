package lukk

import (
	"bytes"
	"context"
	"crypto/hmac"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"go.laravel.com/auth"
	"go.laravel.com/db"
	laravelhash "go.laravel.com/hash"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/text/unicode/norm"
)

func (q *request) email() string      { return q.identifierField("email") }
func (q *request) identifier() string { return q.identifierField(q.cfg.Identifier) }
func (q *request) identifierField(name string) string {
	value := strings.TrimSpace(q.field(name))
	if q.cfg.LowercaseIdentifiers {
		return strings.ToLower(value)
	}
	return value
}
func validEmail(s string) bool { return emailSyntax(s) && validIdentifier(s) }
func emailSyntax(s string) bool {
	// The framework rule also validates domain label lengths and IDNs.
	return !strings.ContainsRune(s, '\u200b') && rule.Email.Validate(context.Background(), validation.Field{Path: "email", Value: s, Present: true}) == nil
}

// Perform slow hashing before taking SQLite's writer lock. Re-check the
// exact hash inside the transaction so a concurrent reset wins.
func (q *request) preparePassword(ctx context.Context, op string) error {
	var hash []byte
	password := q.field("password")
	switch op {
	case "login":
		if fn := q.cfg.Hooks.AuthenticateCredentials; fn != nil {
			var err error
			q.customID, err = fn(q.db.Context(ctx), LoginCredentials{Identifier: q.identifier(), Field: q.cfg.Identifier, Fields: maps.Clone(q.body), Request: q.r})
			return err
		}
		if fn := q.cfg.Hooks.AuthenticateUsing; fn != nil {
			var err error
			q.customID, err = fn(q.db.Context(ctx), q.identifier(), password)
			return err
		}
		if q.attempts != nil {
			hash = q.dummy
			if q.a != nil {
				q.checkedID = q.a.id
				hash = q.a.password
			}
			break
		}
		u, err := q.loginUser(q.db.Writer().Context(ctx))
		if errors.Is(err, sql.ErrNoRows) {
			hash = q.dummy
		} else if err != nil {
			return err
		} else {
			q.checkedID = u.ID
			hash = u.Password
		}
	case "password", "confirm":
		hash = q.a.password
		if op == "password" {
			password = q.field("current_password")
		}
	}
	if op == "login" || op == "password" || op == "confirm" {
		q.checkPassword(ctx, hash, password, op == "login")
	}
	switch op {
	case "password", "register", "reset":
		// The action validates the new password before requesting a hash.
		hash, err := q.makePassword(ctx, norm.NFKC.String(q.field("password")))
		if err != nil {
			return err
		}
		q.hashed = []byte(hash)
	}
	return nil
}

var bcryptShape = regexp.MustCompile(`^\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}$`)

// Keep the cost ceiling consistent for configured, imported and host-provided
// hashes. Each extra round doubles the work, including on failed sign-ins.
const maxPasswordCost = 16

func passwordCost(hash []byte) (int, bool) {
	if !bcryptShape.Match(hash) {
		return 0, false
	}
	cost, err := bcrypt.Cost(hash)
	return cost, err == nil && cost <= maxPasswordCost
}

// Use the spelling that actually verified. A legacy raw password must
// not silently change when a successful login upgrades its bcrypt cost.
func (q *request) checkPassword(ctx context.Context, hash []byte, password string, login bool) {
	candidate, upgrade := q.matchPassword(passwordChecker(ctx), hash, password, login)
	if !login || (q.cfg.RehashOnLogin != nil && !*q.cfg.RehashOnLogin) {
		return
	}
	if upgrade {
		upgraded, err := q.makePassword(ctx, candidate)
		if err != nil {
			slog.ErrorContext(ctx, "Lukk could not derive an upgraded password hash")
			return
		}
		q.hashed = []byte(upgraded)
		q.normalizedUpgrade = candidate != password
	}
}

func (q *request) matchPassword(check func(string, string) bool, hash []byte, password string, login bool) (string, bool) {
	if password == "" || strings.ContainsRune(password, 0) || utf8.RuneCountInString(password) > 255 {
		return "", false
	}
	cost, bcryptHash := passwordCost(hash)
	var upgrade, pad bool
	if bcryptHash {
		if q.cfg.PasswordDriver == "argon2id" {
			upgrade, pad = q.cfg.MigrateBcrypt, true
		} else {
			upgrade = cost <= q.cfg.PasswordCost && q.hasher().NeedsRehash(string(hash))
			pad = cost < q.cfg.PasswordCost
		}
	} else if argon, ok := parseArgon2id(string(hash)); ok {
		upgrade = q.cfg.Argon2id.upgrades(argon.params)
		pad = upgrade || q.cfg.PasswordDriver == "bcrypt"
	} else {
		// Passwordless and unreadable accounts still perform a real derivation.
		hash = q.dummy
		bcryptHash = q.cfg.PasswordDriver != "argon2id"
	}
	spellings := slices.Compact([]string{password, norm.NFKC.String(password)})
	for _, candidate := range spellings {
		checked := candidate
		if bcryptHash {
			checked = checked[:min(len(checked), laravelhash.MaxBytes)]
		}
		if !check(checked, string(hash)) {
			continue
		}
		q.checked = hash
		if checked != candidate {
			q.partialMatch = true
			return "", false
		}
		return candidate, upgrade
	}
	if login && pad {
		// Failed logins still pay the current work factor for each spelling
		// even when the application has disabled automatic upgrades.
		for _, candidate := range spellings {
			if q.cfg.PasswordDriver != "argon2id" {
				candidate = candidate[:min(laravelhash.MaxBytes, len(candidate))]
			}
			check(candidate, string(q.dummy))
		}
	}
	return "", false
}

var errPasswordMoved = errors.New("password changed during verification")

func (q *request) recheckUpgrade(ctx context.Context) {
	q.hashed, q.checked = nil, nil
	candidate := q.field("password")
	if q.normalizedUpgrade {
		candidate = norm.NFKC.String(candidate)
	}
	if passwordChecker(ctx)(candidate, string(q.a.password)) {
		q.checked = q.a.password
	}
}

const partialPasswordMessage = "This password is longer than 72 bytes, which can no longer be checked in full. Reset your password to continue."

func (q *request) verifyCredentials() (LoginResult, *AuthError, error) {
	var zero LoginResult
	var a *account
	var err error
	custom := q.cfg.Hooks.AuthenticateUsing != nil || q.cfg.Hooks.AuthenticateCredentials != nil
	if q.customID > 0 {
		a, err = byID(q.tx, q.customID)
	} else if !custom || q.cfg.LockoutAttempts > 0 && q.identifier() != "" {
		// A refused custom login needs a candidate only for account lockout.
		// Its request field need not be a column the provider can query.
		a, err = q.loginAccount()
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return zero, nil, err
	}
	q.a = a
	correct := a != nil && loginMatches(a.id, q.customID, q.checkedID, q.checked, a.password)
	if !correct && q.hashed != nil && a != nil && a.id == q.checkedID {
		// No counters, events or credentials have changed in this transaction.
		return zero, nil, errPasswordMoved
	}
	if correct && q.partialMatch {
		if res, err := q.loginBudget(false); err != nil || res != nil {
			return zero, res, err
		}
		if q.attempts != nil {
			return zero, validationError(fieldErrors{q.cfg.Identifier: partialPasswordMessage}), q.finishLogin(false)
		}
		return zero, validationError(fieldErrors{q.cfg.Identifier: partialPasswordMessage}), nil
	}
	if res, err := q.loginBudget(correct); err != nil || res != nil {
		return zero, res, err
	}
	if ok, err := q.loginAttempt(correct); !ok || err != nil {
		if q.lockedAt != nil {
			return zero, q.lockedError(q.cfg.Identifier), err
		}
		failure := auth.LoginFailed[Principal]{Login: q.field(q.cfg.Identifier)}
		if a != nil {
			p := q.identity()
			failure.User = &p
		}
		q.frameworkEvents = append(q.frameworkEvents, failure)
		return zero, q.badCredentials(), err
	}
	// The locked account still contains the exact hash checked above. A
	// concurrent reset changes it and fails the comparison before this point.
	if q.hashed != nil {
		if err = q.upgradePassword(); err != nil {
			return zero, nil, err
		}
	}
	if err = q.release("confirm"); err != nil {
		return zero, nil, err
	}
	q.frameworkEvents = append(q.frameworkEvents, auth.CredentialsValidated[Principal]{User: q.identity()})
	if q.cfg.BlockUnverified && q.verifiesEmail() && !a.verified {
		return zero, unverifiedError(), nil
	}
	return q.firstFactor(passwordMethod)
}

// A local rehash is optional. Isolate the write so a failed statement on
// PostgreSQL leaves the login transaction usable. Never ignore a provider's
// refusal or proceed without confirming the locked credential is unchanged.
func (q *request) upgradePassword() error {
	if _, custom := q.cfg.Users.(PasswordUpdater); custom {
		return q.savePassword()
	}
	var writeErr error
	err := q.tx.savepoint(func(ctx context.Context) error {
		if err := q.saveLocalPassword(ctx); err != nil {
			writeErr = fmt.Errorf("upgrading password: %w", err)
		}
		return writeErr
	})
	if err == nil {
		q.a.password = q.hashed
		return nil
	}
	// A savepoint failure, including a rollback error joined to the
	// write error, leaves the transaction unsafe to continue.
	if err != writeErr {
		return err
	}
	current, readErr := byID(q.tx, q.a.id)
	if readErr != nil || !q.a.sameCredential(current) {
		return errors.Join(err, readErr)
	}
	slog.ErrorContext(q.tx.ctx, "Lukk could not persist an upgraded password hash")
	return nil
}

// firstFactor also handles pre-enrolled users returned by registration hooks.
// A possession-only passkey followed by OTP does not prove two factor categories.
func (q *request) firstFactor(amr string) (LoginResult, *AuthError, error) {
	if !q.a.factorEnabled() || !q.EnforcesTwoFactor() {
		pair, err := q.start(amr, nil)
		return LoginResult{Pair: &pair}, nil, err
	}
	token := secret()
	err := storeChallenge(q.tx, token, "otp", &q.a.id, nil, q.now, q.cfg.ChallengeTTL, q.a.factorBinding(token, amr))
	return LoginResult{ChallengeToken: token}, nil, err
}

func (q *request) badCredentials() *AuthError {
	return validationError(fieldErrors{q.cfg.Identifier: "These credentials do not match our records."})
}

func unverifiedError() *AuthError {
	return &AuthError{Status: 403, Message: "Your email address is not verified."}
}

// Rotation never makes an old multi-factor login recent again. Verify the
// signed time against the original session, including at the clock-skew edge.
func (q *request) recentMFA() bool {
	at := q.claims.AuthTime
	if at < 0 || !slices.Contains(q.claims.AMR, "mfa") {
		return false
	}
	if q.f != nil {
		auth := sessionAuthentication(q.f.AuthenticationJSON, q.f.AMR, q.f.Created)
		if auth.AuthTime == nil || at != *auth.AuthTime || at > q.f.Created {
			return false
		}
	}
	age := q.now - at
	return age >= -q.cfg.Leeway && age <= q.cfg.MFAMaxAge
}

// ensurePasswordLevel evaluates the assurance of a presented token. A test
// identity without a token has no sign-in level to evaluate. Authorization
// and the password check are separate and still require a live session.
func (q *request) ensurePasswordLevel(field string) (*AuthError, error) {
	if q.claims != nil && !q.recentMFA() {
		required := q.EnforcesTwoFactor() && q.a.factorEnabled()
		if !required && q.wa != nil {
			user, err := q.credentials()
			if err != nil {
				return nil, err
			}
			required = user.hasVerifiedKey()
		}
		if required {
			message := "This account has a second factor. Confirm with a passkey that verifies you, or sign in again with your second factor first."
			if field == "current_password" {
				message = "This account has a second factor. Sign in again with your second factor, or with a passkey that verifies you, then change the password."
			}
			return validationError(fieldErrors{field: message}), nil
		}
	}
	return nil, nil
}

func (q *request) stepUp(field string) (*AuthError, error) {
	if q.claims == nil {
		return unauthenticatedError(), nil
	}
	if refusal, err := q.ensurePasswordLevel(field); err != nil || refusal != nil {
		return refusal, err
	}
	correct := q.hasCheckedPassword() && bytes.Equal(q.checked, q.a.password)
	if correct && q.partialMatch {
		return validationError(fieldErrors{field: partialPasswordMessage}), nil
	}
	if ok, err := q.authenticate("confirm", correct); !ok || err != nil {
		if q.lockedAt != nil {
			return q.lockedError(field), err
		}
		return validationError(fieldErrors{field: "The provided password is incorrect."}), err
	}
	return nil, nil
}

func (q *request) replacePassword(except string) error {
	if err := q.savePassword(); err != nil {
		return err
	}
	sweep := "DELETE FROM lukk_challenges WHERE user_id=?"
	if !q.cfg.usesChallengeResets() {
		sweep += " AND kind <> 'reset'"
	}
	if _, err := q.tx.Exec(sweep, q.a.id); err != nil {
		return err
	}
	for _, purpose := range []string{"login", "confirm"} {
		if err := q.release(purpose); err != nil {
			return err
		}
	}
	if q.claims != nil {
		q.record(Event{Kind: PasswordChanged})
		q.frameworkEvents = append(q.frameworkEvents, auth.OtherDevicesLoggedOut[Principal]{User: q.identity()})
	} else {
		q.frameworkEvents = append(q.frameworkEvents, auth.PasswordReset[Principal]{User: q.identity()})
		if q.cfg.RevokePasskeysOnReset {
			if err := q.removeAllPasskeys(); err != nil {
				return err
			}
		}
		if q.cfg.PreserveSessionsOnReset {
			return nil
		}
	}
	if err := q.revokeFamilies(except); err != nil {
		return err
	}
	if q.claims != nil && !q.cfg.usesChallengeResets() {
		// As in PHP, a broker outage must not prevent a password change.
		// Isolate SQL failures in a savepoint when the writer is shared.
		err := db.Transaction(q.tx.resetWriter(), func(ctx context.Context) error {
			return q.cfg.ResetTokens.DeleteForUser(ctx, q.a.id)
		})
		if err != nil {
			slog.ErrorContext(q.tx.ctx, "Lukk could not invalidate a pending reset after password change")
		}
	}
	return nil
}

func (q *request) notifyVerification() error {
	u, _ := url.Parse(q.cfg.AuthURL)
	path := strings.TrimRight(u.EscapedPath(), "/") + "/email/verify/" + q.a.subject + "/" + verificationHash(q.a.email)
	link, err := q.links.TemporarySignedURL(path, time.Duration(q.cfg.VerificationTTL)*time.Second, nil)
	if err != nil {
		return err
	}
	q.queueNotification("verify", link)
	return nil
}

func (q *request) queueNotification(kind, link string) {
	q.after = func(ctx context.Context) error {
		// Never disclose whether an inbox exists through the transport's errors.
		if err := q.cfg.Notify(ctx, q.a.email, kind, link); err != nil {
			slog.ErrorContext(ctx, "Lukk notification dispatch failed", "kind", kind)
		} else if kind == "reset" {
			q.dispatchAuth(ctx, auth.PasswordResetLinkSent[Principal]{User: q.identity()})
		}
		return nil
	}
}

func emailHash(email string) string { return hex.EncodeToString(digest(email)) }

func appendQuery(target, query string) string {
	separator := "?"
	if strings.Contains(target, "?") {
		separator = "&"
	}
	return target + separator + query
}

// A lookup after a credential check must refer to the same account and
// credential, including when a host reuses a local numeric identifier.
func (a *account) sameCredential(current *account) bool {
	return a.handle == current.handle && a.subject == current.subject && hmac.Equal(a.password, current.password)
}

func (q *request) hasCheckedPassword() bool { return len(q.checked) != 0 }
