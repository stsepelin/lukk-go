package lukk

import (
	"context"
	"errors"
	"maps"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/hash"
	"go.laravel.com/model"
	"go.laravel.com/validation"
	"go.laravel.com/web"
	"golang.org/x/text/unicode/norm"
)

// RegistrationInput contains application fields and the password spelling
// the built-in hasher will store. Request is nil for direct calls.
type RegistrationInput struct {
	Fields             map[string]any
	Request            *web.Request
	NormalizedPassword string
	// CheckingStoredPassword is true on a second pass for the built-in
	// creator. Only password errors are read on this pass.
	CheckingStoredPassword bool
}

func (q *request) applyRegistrationRules(ctx context.Context) error {
	password, isString := q.body["password"].(string)
	normalized := norm.NFKC.String(password)
	selected, err := q.cfg.Hooks.RegistrationRules(q.db.Context(ctx), RegistrationInput{Fields: maps.Clone(q.body), Request: q.r, NormalizedPassword: normalized})
	if q.body["password"] != nil && (!isString || strings.ContainsRune(password, 0)) {
		var refusal *AuthError
		if errors.As(err, &refusal) && refusal.Fields["password"] != "" {
			return err
		}
		if err != nil && refusal == nil {
			return err
		}
		reason := "format is invalid"
		if !isString {
			reason = "must be a string"
		}
		return validationError(fieldErrors{"password": fieldMessage("password", reason)})
	}
	if err != nil {
		return err
	}
	if selected == nil {
		return errors.New("registration rules must return validated fields")
	}
	if selected["password"] != nil && selected["password"] != password {
		return errors.New("registration rules must preserve the password")
	}
	custom := q.cfg.Hooks.RegisterUsing != nil
	if !custom && password != normalized {
		if err := q.checkStoredPassword(ctx, password, normalized); err != nil {
			return err
		}
	}
	q.body = maps.Clone(selected)
	if !custom {
		if name := strings.TrimSpace(q.field("name")); name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > 255 || strings.ContainsRune(name, 0) {
			return validationError(fieldErrors{"name": "A valid name is required."})
		}
		if id := q.identifier(); id == "" || !validIdentifier(id) {
			return validationError(fieldErrors{q.cfg.Identifier: "A valid identifier is required."})
		}
		if (q.cfg.Identifier == "email" || q.cfg.EmailVerification || q.cfg.PasswordReset || q.email() != "") && !validEmail(q.email()) {
			return validationError(fieldErrors{"email": "The email address is invalid."})
		}
	}
	// Even a replacement policy must leave the built-in creator with
	// a credential the login endpoint can accept.
	if q.cfg.PasswordDriver == "argon2id" && !custom && (q.field("password") == "" || utf8.RuneCountInString(password) > 255) {
		return validationError(fieldErrors{"password": "A password of at most 255 characters is required."})
	}
	if q.field("password") == "" || q.cfg.PasswordDriver != "argon2id" && len(normalized) > hash.MaxBytes {
		if !custom {
			return validationError(fieldErrors{"password": "A password that fits within 72 bytes is required."})
		}
		// A custom creator may provision a passwordless identity, or install
		// its own credential. Never truncate a password to fit bcrypt.
		q.hashed = []byte{}
		return nil
	}
	encoded, err := q.makePassword(ctx, normalized)
	if err == nil {
		q.hashed = []byte(encoded)
	}
	return err
}

// Keep confirmations in sync, including nested fields used by custom
// policies. Leave the input and the first pass's selected fields untouched.
func respellPassword(value any, typed, stored string) any {
	switch v := value.(type) {
	case string:
		if v == typed {
			return stored
		}
	case object:
		out := make(object, len(v))
		for key, x := range v {
			out[key] = respellPassword(x, typed, stored)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, x := range v {
			out[i] = respellPassword(x, typed, stored)
		}
		return out
	}
	return value
}

func (q *request) checkStoredPassword(ctx context.Context, typed, stored string) error {
	_, err := q.cfg.Hooks.RegistrationRules(q.db.Context(ctx), RegistrationInput{
		Fields: respellPassword(q.body, typed, stored).(object), Request: q.r, NormalizedPassword: stored, CheckingStoredPassword: true,
	})
	if err == nil {
		return nil
	}
	var refusal *AuthError
	if !errors.As(err, &refusal) || refusal.Status != 422 || len(refusal.Fields) == 0 {
		return err
	}
	var fields validation.Errors
	for _, msg := range refusal.Validation.Messages("password") {
		fields.Add("password", msg)
	}
	if len(fields) == 0 && refusal.Fields["password"] != "" {
		fields.Add("password", refusal.Fields["password"])
	}
	if len(fields) == 0 {
		return nil
	}
	return ValidationError(fields)
}

func (q *request) registrationConflict(ctx context.Context) string {
	field := q.cfg.Identifier
	if format := q.cfg.Hooks.RegistrationConflict; format != nil {
		if message := format(ctx, field, q.field(field)); message != "" {
			return message
		}
	}
	return taken(field)
}

func taken(field string) string {
	return "The " + strings.ReplaceAll(field, "_", " ") + " has already been taken."
}

func (q *request) createAccount() (LoginResult, *AuthError, error) {
	var zero LoginResult
	handle := secret()
	u := models.User{Name: strings.TrimSpace(q.field("name")), Password: q.hashed, Handle: handle}
	if email := q.email(); email != "" {
		u.Email = &email
	}
	if q.cfg.Identifier != "email" && q.identifier() != "" {
		name := q.identifier()
		u.Username = &name
	}
	// The savepoint keeps the outer transaction usable after a duplicate
	// insert on PostgreSQL, including when a host creates the account.
	err := q.tx.savepoint(func(ctx context.Context) error {
		if host, ok := q.cfg.Users.(hostAccounts); ok {
			var err error
			u.ID, err = host.createHost(ctx, u, q.body)
			return err
		}
		hook := q.cfg.Hooks.RegisterUsing
		if hook == nil {
			return model.Create(ctx, &u)
		}
		if err := hook(ctx, &u, q.body); err != nil {
			return err
		}
		// A first-or-create hook may have returned an existing user. Never
		// issue credentials unless this registration owns the stored handle.
		stored, err := model.Find[models.User](ctx, u.ID)
		if err != nil && !db.IsNotFound(err) {
			return err
		}
		if err != nil || stored.Handle != handle {
			return errors.New("registration hook must create a new account")
		}
		return nil
	})
	if db.IsUniqueViolation(err) && q.registrationTaken() {
		return zero, validationError(fieldErrors{q.cfg.Identifier: q.registrationConflict(q.tx.ctx)}), nil
	}
	if err != nil {
		return zero, nil, err
	}
	id := u.ID
	if id <= 0 {
		return zero, nil, errors.New("registration must persist a new user")
	}
	if registrar, ok := q.cfg.Users.(SubjectRegistrar); ok {
		if err = registrar.RegisterSubject(q.tx.ctx, id); err != nil {
			return zero, nil, err
		}
	}
	q.a, err = byID(q.tx, id)
	if err != nil {
		return zero, nil, err
	}
	q.frameworkEvents = append(q.frameworkEvents, auth.Registered[Principal]{User: q.identity()})
	if q.cfg.EmailVerification && q.verifiesEmail() && !q.a.verified {
		if err = q.notifyVerification(); err != nil {
			return zero, nil, err
		}
	}
	blocked := q.cfg.BlockUnverified && q.verifiesEmail() && !q.a.verified
	if q.cfg.RegisterOnly || blocked {
		return LoginResult{Registered: true, RequiresVerification: blocked}, nil, nil
	}
	result, refusal, err := q.firstFactor(passwordMethod)
	result.Registered = true
	return result, refusal, err
}

// A creator may have other unique indexes. Only translate a violation if the
// login identifier is taken. Keep a failed probe inside its own savepoint.
func (q *request) registrationTaken() bool {
	field, value := q.cfg.Identifier, q.identifier()
	probe := q.tx.ctx
	if host, ok := q.cfg.Users.(hostAccounts); ok {
		probe = host.directory().context(probe)
	}
	taken, err := db.TransactionValue(probe, func(ctx context.Context) (bool, error) {
		switch users := q.cfg.Users.(type) {
		case DatabaseUsers, *DatabaseUsers, SubjectUsers, *SubjectUsers:
			query := model.Query[models.User]().WhereNull("provider_key").Where(databaseLoginColumn(field), "=", value)
			return registrationExists(ctx, query)
		case interface {
			registrationHolder(context.Context, string) (bool, error)
		}:
			return users.registrationHolder(ctx, value)
		default:
			_, err := q.cfg.Users.FindByIdentifier(ctx, field, value)
			return err == nil, err
		}
	})
	return err == nil && taken
}

// A conflicting registration must not provision local state for a host user.
func (h HostUsers[U]) registrationHolder(ctx context.Context, value string) (bool, error) {
	return providerRegistration(ctx, h.Provider, value)
}

func (u LaravelUsers) registrationHolder(ctx context.Context, value string) (bool, error) {
	return providerRegistration(ctx, u.Provider, value)
}

func providerRegistration[U auth.Authenticatable](ctx context.Context, provider auth.Users[U], value string) (bool, error) {
	if column := modelLoginColumn(provider); column != "" {
		return registrationExists(ctx, model.Query[U]().Where(column, "=", value))
	}
	if provider == nil {
		return false, nil
	}
	// A custom provider owns its aliases and eligibility checks.
	user, err := provider.FindForLogin(ctx, value)
	return user != nil, err
}

func registrationExists[U any](ctx context.Context, query *model.Builder[U]) (bool, error) {
	// A locking read on PostgreSQL can fail if a visible row changed after
	// the caller's repeatable-read snapshot. Ask that snapshot first.
	exists, err := query.Exists(ctx)
	if exists || err != nil {
		return exists, err
	}
	// A locking read on a newer row aborts the caller's entire transaction
	// with MariaDB snapshot isolation. Probe the committed writer outside
	// that snapshot and bound the wait for another pool connection.
	if db.From(ctx).Dialect() == db.MariaDB {
		probe, cancel := context.WithTimeout(db.Writer(db.Outside(ctx)), time.Second)
		defer cancel()
		return query.Exists(probe)
	}
	// MySQL's locking read can see a winner committed since the snapshot.
	return query.SharedLock().Exists(ctx)
}
