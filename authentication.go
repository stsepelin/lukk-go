package lukk

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"time"

	"database/sql"
	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/validation"
	"go.laravel.com/web"
)

// LoginResult describes a completed session, a pending second factor, or
// registration without a session. Only a non-nil Pair grants access.
type LoginResult struct {
	Pair                 *TokenPair
	ChallengeToken       string
	Registered           bool
	RequiresVerification bool
}

// AuthError is an expected refusal. Storage and application errors are
// returned separately and must never be shown to a client.
type AuthError struct {
	Status     int
	Ability    string
	Reason     string
	Message    string
	Fields     map[string]string
	Validation validation.Errors
	RetryAfter time.Duration
}

func (e *AuthError) Error() string   { return e.Message }
func (e *AuthError) StatusCode() int { return e.Status }

// Respond preserves the field errors and retry interval when a host uses web.Fail.
func (e *AuthError) Respond(*web.Request) *web.Response {
	return e.response().WithHeader("Cache-Control", "no-store")
}

func (e *AuthError) response() *web.Response {
	if e.Status == 401 {
		return unauthenticated()
	}
	if e.Status == 403 && e.Ability != "" {
		return denied(e.Ability, true)
	}
	res := message(e.Status, e.Message)
	if e.Reason != "" {
		res = web.JSON(object{"message": e.Message, "reason": e.Reason}).WithStatus(e.Status)
	}
	if len(e.Fields) > 0 {
		issues := e.Validation
		summary := e.Message
		if len(issues) == 0 {
			failure := validationError(e.Fields)
			issues, summary = failure.Validation, failure.Message
		}
		res = web.JSON(object{"message": summary, "errors": issues}).WithStatus(e.Status)
	}
	if e.Status == http.StatusTooManyRequests || e.RetryAfter > 0 {
		// Retry-After accepts whole seconds. A fractional wait must not
		// cause an immediate retry or advertise an earlier deadline.
		seconds := 1 + (max(e.RetryAfter, time.Nanosecond)-1)/time.Second
		res = res.WithHeader("Retry-After", strconv.FormatInt(int64(seconds), 10))
	}
	return res
}

// Return expected refusals as responses so the request's claim and
// throttle commit. A storage error must roll both back.
func actionResponse(res *web.Response, err error) (*web.Response, error) {
	if refusal, ok := err.(*AuthError); ok {
		return refusal.response(), nil
	}
	return res, err
}

// LoginCredentials contains the original fields and the normalized lookup
// key. Request is available only on HTTP calls. Never log credentials.
type LoginCredentials struct {
	Identifier string
	Field      string
	Fields     map[string]any
	Request    *web.Request
}

// Attempt checks a password using the same limits and lockouts as POST /login.
// Supply a trusted caller key (usually the client IP), never a client-chosen value.
func (s *Server) Attempt(ctx context.Context, caller, identifier, password string) (LoginResult, error) {
	return s.AttemptWith(ctx, caller, object{s.cfg.Identifier: identifier, "password": password})
}

// AttemptWith accepts exactly the same fields as the HTTP login endpoint.
func (s *Server) AttemptWith(ctx context.Context, caller string, fields map[string]any) (LoginResult, error) {
	q := &request{Server: s, caller: callerAddress(caller, s.cfg.IPv6Prefix), body: maps.Clone(fields)}
	return q.attempt(ctx)
}

func login(q *request) (*web.Response, error) { return q.loginResponse(q.attempt(q.r)) }

func (q *request) attempt(ctx context.Context) (LoginResult, error) {
	started := time.Now()
	result, err := q.attemptPassword(ctx)
	if err != nil {
		if refusal, ok := err.(*AuthError); ok && refusal.Status == 429 {
			q.dispatchAuth(ctx, auth.LoginThrottled{Login: q.field(q.cfg.Identifier), IP: q.ip(), RetryAfter: refusal.RetryAfter})
		} else {
			time.Sleep(q.cfg.LoginTimebox - time.Since(started))
		}
	}
	return result, err
}

func (q *request) attemptPassword(ctx context.Context) (LoginResult, error) {
	var zero LoginResult
	if err := q.consume(ctx, "ip:"+q.ip(), 30); err != nil {
		return zero, err
	}
	if fields := q.validateLogin(); len(fields) > 0 {
		return zero, ValidationError(fields)
	}
	if q.cfg.LockoutAttempts > 0 && q.identifier() != "" {
		if err := q.checkIdentifierLock(ctx); err != nil {
			return zero, err
		}
		if q.lockedAt != nil {
			return zero, q.lockedError(q.cfg.Identifier)
		}
	}
	if err := q.checkLoginBudget(ctx); err != nil {
		return zero, err
	}
	if err := q.reserveLogin(ctx); err != nil {
		return zero, err
	}
	if q.lockedAt != nil {
		return zero, q.lockedError(q.cfg.Identifier)
	}
	q.dispatchAuth(ctx, auth.AttemptingLogin{Login: q.field(q.cfg.Identifier)})
	if err := q.preparePassword(ctx, "login"); err != nil {
		return zero, err
	}
	result, err := q.completeLogin(ctx, q.verifyCredentials)
	if !errors.Is(err, errPasswordMoved) {
		return result, err
	}
	// The conflicting write won. Recheck outside the lock, keeping the
	// original attempt reservation, and never write a second upgrade.
	q.recheckUpgrade(ctx)
	return q.completeLogin(ctx, q.verifyCredentials)
}

// Commit expected refusals so that failed attempts and consumed challenges
// survive. A failed write, hook, or commit must never release a token pair.
func (q *request) completeLogin(ctx context.Context, run func() (LoginResult, *AuthError, error)) (LoginResult, error) {
	var result LoginResult
	var refusal *AuthError
	err := q.withTransaction(ctx, func() error {
		var err error
		result, refusal, err = run()
		return err
	})
	if err != nil {
		return LoginResult{}, err
	}
	if refusal != nil {
		return LoginResult{}, refusal
	}
	return result, nil
}

func (q *request) consume(ctx context.Context, key string, limit int) error {
	var until int64
	err := q.runTransaction(ctx, q.beginLocal, func() error {
		var err error
		until, err = q.reserveLimit(q.tx, key, limit, 1)
		return err
	})
	if err != nil {
		return err
	}
	if until > 0 {
		return q.rateError(key, until)
	}
	return nil
}

// Registration includes any application fields consumed by registration hooks.
// Built-in fields always take precedence over Extra.
type Registration struct {
	Name, Email, Username          string
	Password, PasswordConfirmation string
	Extra                          map[string]any
}

// Register creates an account under the default guard's registration policy.
// On the guard's connection it joins the caller's Laravel transaction. Wait
// for the outer commit before handing any returned credentials to the client.
// With a separate directory, call Register outside the caller's transaction.
func (s *Server) Register(ctx context.Context, caller string, in Registration) (LoginResult, error) {
	body := object{}
	for k, v := range in.Extra {
		body[k] = v
	}
	body["name"], body["email"], body["username"] = in.Name, in.Email, in.Username
	body["password"], body["password_confirmation"] = in.Password, in.PasswordConfirmation
	q := &request{Server: s, caller: callerAddress(caller, s.cfg.IPv6Prefix), body: body}
	return q.register(ctx)
}

func register(q *request) (*web.Response, error) { return q.loginResponse(q.register(q.r)) }

func (q *request) register(ctx context.Context) (LoginResult, error) {
	var zero LoginResult
	if q.extra || !q.cfg.Registration {
		return zero, errors.New("registration is disabled")
	}
	// Scope both the registration budget and account creation to savepoints
	// on the caller's connection. Never rebind the shared server.
	if parent := q.db.Within(ctx); parent.InTransaction() {
		// A later caller rollback cannot undo a separate directory commit.
		if host, ok := q.cfg.Users.(hostAccounts); ok && db.From(host.directory().context(parent.Context(ctx))) != parent {
			return zero, errors.New("registration with a separate user directory must run outside a caller transaction")
		}
		scoped := *q.Server
		scoped.db = parent
		q.Server = &scoped
	}
	if err := q.consume(ctx, "register:"+q.ip(), 10); err != nil {
		return zero, err
	}
	if q.cfg.Hooks.RegistrationRules != nil {
		if err := q.applyRegistrationRules(ctx); err != nil {
			return zero, err
		}
		return q.completeLogin(ctx, q.createAccount)
	}
	if hook := q.cfg.Hooks.RegisterValidation; hook != nil {
		if fields := hook(q.db.Context(ctx), q.body); len(fields) > 0 {
			return zero, validationError(fields)
		}
	}
	fields, err := q.passwordErrors(ctx, "register")
	if err != nil {
		return zero, err
	}
	if len(fields) > 0 {
		// Still report an already-taken identifier alongside other field
		// errors. The unique constraint remains authoritative on success.
		field := q.cfg.Identifier
		if len(fields.Messages(field)) == 0 && q.cfg.Hooks.RegisterUsing == nil {
			_, err := q.cfg.Users.FindByIdentifier(q.db.Writer().Context(ctx), field, q.identifier())
			if err == nil {
				duplicate := validation.FieldError{Field: field, Messages: []string{q.registrationConflict(q.db.Context(ctx))}}
				i := 0
				if fields[0].Field == "name" {
					i++
				}
				fields = slices.Insert(fields, i, duplicate)
			} else if !errors.Is(err, sql.ErrNoRows) {
				return zero, err
			}
		}
		return zero, ValidationError(fields)
	}
	if err := q.preparePassword(ctx, "register"); err != nil {
		return zero, err
	}
	return q.completeLogin(ctx, q.createAccount)
}
