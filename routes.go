package lukk

import (
	"context"
	"database/sql"
	"errors"
	"mime"
	"net/http"
	"strings"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

type object = map[string]any
type action func(*request) (*web.Response, error)
type request struct {
	*Server
	r                 *web.Request
	tx                *repository
	now               int64
	body              object
	json, proof       bool
	a                 *account
	f                 *family
	claims            *claims
	after             func(context.Context) error
	checked, hashed   []byte
	checkedID         int64
	otpOwner          int64
	partialMatch      bool
	normalizedUpgrade bool
	events            []Event
	frameworkEvents   []any
	spentBearer       bool
	customID          int64
	lockedAt          *int64
	attempts          []reservation
	caller            string
	refreshSnapshot   *family
	mint              *mintData
	outcome           *LoginResult
	refreshCookie     *http.Cookie
}

func (q *request) field(name string) string { s, _ := q.body[name].(string); return s }
func message(status int, msg string) *web.Response {
	return web.JSON(object{"message": msg}).WithStatus(status)
}
func unauthenticated() *web.Response {
	return message(401, "Unauthenticated.").WithHeader("WWW-Authenticate", "Bearer")
}
func bearerRefusal(r *web.Request, res *web.Response) *web.Response {
	if bearer(r) != "" {
		return res.WithHeader("WWW-Authenticate", `Bearer error="invalid_token", error_description="The access token is expired, revoked, or otherwise invalid."`)
	}
	return res
}

func denied(ability string, pinned bool) *web.Response {
	description := "The token lacks the required ability."
	reason := "This action requires a token with the ability to perform it."
	if pinned {
		description = "This token may not perform account-security operations."
		reason = "This token was issued with a fixed set of abilities, and none of them is " + strings.ReplaceAll(ability, " ", " or ") + "."
	}
	return message(403, reason).WithHeader("WWW-Authenticate", `Bearer error="insufficient_scope", error_description="`+description+`", scope="`+ability+`"`)
}
func bearer(r *web.Request) string {
	kind, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if strings.EqualFold(kind, "Bearer") {
		return token
	}
	return ""
}

const (
	public = "public"
	signed = "signed"
)

// Routes mounts authentication on the supplied Laravel Go route group.
// The caller chooses its prefix and owns application routes such as /user.
func (s *Server) Routes(router *routing.Router) {
	if s.cfg.DisableRoutes {
		return
	}
	if s.cfg.Domain != "" {
		router = router.Domain(s.cfg.Domain)
	}
	router = router.Limits(web.Limits{Body: 128 << 10, Uploads: 128 << 10})
	// A verification URL can be opened by a browser. Let it negotiate the
	// response using Accept, outside the JSON and guard selection group.
	if !s.extra && s.cfg.EmailVerification {
		router.Get("/email/verify/{id}/{hash}", s.handle(public, false, "email", verifyEmail)).Name("lukk.verification.verify")
	}
	if s.registry != nil {
		router = router.Middleware(UseGuard(s.cfg.Guard))
	}
	r := router.JSON()
	r.Get("/jwks", s.JWKS)
	r.Post("/login", s.handle(public, false, "login", login))
	r.Post("/refresh", s.handle(public, false, "refresh", refresh))
	r.Post("/logout", s.handle(public, false, "logout", logout))
	r.Post("/session/claim", s.handle(signed, false, "claim", func(*request) (*web.Response, error) { return web.NoContent(), nil }))
	if !s.cfg.DisableLogoutAll {
		r.Delete("/sessions", s.handle(AbilitySessions, false, "logout-all", endSessions))
	}
	r.Delete("/sessions/others", s.handle(AbilitySessions, false, "", endOthers))
	r.Post("/confirm-password", s.handle(AbilityAccount, false, "confirm", confirmPassword))
	if s.EnforcesTwoFactor() {
		r.Post("/two-factor-challenge", s.handle(public, false, "challenge", challengeLogin))
	}
	if s.extra {
		return
	}
	if !s.cfg.DisableChangePassword {
		r.Post("/password", s.handle(AbilityAccount, false, "password", changePassword))
	}
	if !s.cfg.DisableAccountDeletion {
		r.Get("/account/export", s.handle(AbilityAccountDelete, true, "export", exportAccount))
		r.Delete("/account", s.handle(AbilityAccountDelete, true, "", deleteAccount))
	}
	if s.cfg.Registration {
		r.Post("/register", s.handle(public, false, "register", register))
	}
	if s.cfg.EmailVerification {
		r.Post("/email/verification-notification", s.handle(signed, false, "email", sendVerification))
	}
	if s.cfg.PasswordReset {
		r.Post("/forgot-password", s.handle(public, false, "forgot", forgot))
		r.Post("/reset-password", s.handle(public, false, "reset", reset))
	}
	if s.cfg.TwoFactor {
		r.Post("/two-factor", s.handle(signed, true, "", enableTOTP))
		r.Delete("/two-factor", s.handle(signed, true, "", disableTOTP))
		r.Post("/two-factor/confirm", s.handle(signed, true, "enroll", confirmTOTP))
		r.Get("/two-factor/recovery-codes", s.handle(AbilityAccount, false, "", recoveryCount))
		r.Post("/two-factor/recovery-codes", s.handle(signed, true, "", regenerate))
	}
	if s.wa != nil {
		r.Post("/passkeys/login-options", s.handle(public, false, "passkeys", loginOptions))
		r.Post("/passkeys/login", s.handle(public, false, "passkey-login", passkeyLogin))
		r.Post("/confirm-passkey/options", s.handle(AbilityAccount, false, "passkeys", confirmOptions))
		r.Post("/confirm-passkey", s.handle(AbilityAccount, false, "passkey-confirm", confirmPasskey))
		r.Get("/passkeys", s.handle(AbilityAccount, false, "", listPasskeys))
		r.Post("/passkeys/registration-options", s.handle(signed, true, "", registrationOptions))
		r.Post("/passkeys", s.handle(signed, true, "", registerPasskey))
		r.Delete("/passkeys/{credentialId}", s.handle(signed, true, "", removePasskey))
	}
}

// Principal identifies the authenticated subject and the presented grant.
type Principal struct {
	verifiedClaims, assumedClaims *AccessClaims
	storedPin                     bool
	verifiedID                    int64
	server                        *Server
	Guard, FamilyID, Subject      string
	ID                            int64
	Email, Username, Name         string
	Verified, Pinned              bool
	Abilities                     Abilities
}

// Protect authenticates before calling an application handler. The handler
// runs outside the SQLite transaction and may safely perform its own queries.
func (s *Server) Protect(next func(*web.Request, Principal) *web.Response) web.Handler {
	guard := auth.Via(s.Authenticate).Optional()
	handler := func(r *web.Request) *web.Response {
		return guard.Handle(r, func(r *web.Request) *web.Response {
			p := auth.User[Principal](r)
			if p == nil || p.Guard != s.cfg.Guard {
				return bearerRefusal(r, unauthenticated()).WithHeader("Cache-Control", "no-store")
			}
			return next(r.WithContext(WithVerifiedToken(r.Context(), p)), *p)
		})
	}
	if s.registry == nil {
		return handler
	}
	selectGuard := UseGuard(s.cfg.Guard)
	return func(r *web.Request) *web.Response { return selectGuard.Handle(r, handler) }
}

// User returns the Laravel resource envelope consumed by lukk-core.
func (s *Server) User() web.Handler {
	return s.Protect(func(_ *web.Request, p Principal) *web.Response {
		data := struct {
			UserResource
			Email    string `json:"email"`
			Username string `json:"username,omitempty"`
			Name     string `json:"name,omitempty"`
		}{p.Resource(), p.Email, p.Username, p.Name}
		return web.JSON(object{"data": data}).WithHeader("Cache-Control", "no-store")
	})
}

func (s *Server) handle(gate string, confirmed bool, op string, run action) web.Handler {
	return func(r *web.Request) *web.Response {
		q := &request{Server: s.bound(r), r: r, now: s.now().Unix()}
		res, err := q.dispatch(gate, confirmed, op, run)
		if err != nil {
			return web.Fail(err)
		}
		// Only a rejected access token warrants invalid_token. An unrelated
		// bearer accompanying a failed refresh says nothing about its validity.
		if gate != public && res != nil && res.Status == http.StatusUnauthorized && res.Header.Get("WWW-Authenticate") == "Bearer" {
			res = bearerRefusal(r, res)
		}
		return q.finishResponse(op, res)
	}
}

func (q *request) dispatch(gate string, confirmed bool, op string, run action) (*web.Response, error) {
	r := q.r
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	q.json = media == "application/json" && len(r.Header.Values("Content-Type")) == 1
	site := r.Header.Get("Sec-Fetch-Site")
	q.proof = q.json || site == "same-origin" || site == "none"
	if q.cfg.CookieMode && !q.proof {
		switch op {
		case "login", "register", "refresh", "challenge", "passkey-login":
			return message(415, "This request must be sent as JSON."), nil
		}
	}
	if q.json || media == "application/x-www-form-urlencoded" || media == "multipart/form-data" {
		input, err := r.Bind[object]()
		if err != nil {
			return nil, err
		}
		q.body = input
	}
	if gate != public {
		var err error
		q.claims, err = q.verifyAccess(r, bearer(r), true)
		if err != nil {
			return nil, err
		}
		if q.claims == nil {
			return unauthenticated(), nil
		}
	}
	if op == "password" || op == "confirm" || op == "email" {
		return run(q)
	}
	if gate == public {
		// These actions own their rate limits and transactions, including when
		// invoked by a host without an HTTP request.
		switch op {
		case "login", "register", "challenge", "forgot", "reset":
			return run(q)
		}
		if res, err := q.throttle(op); err != nil || res != nil {
			return res, err
		}
	}
	if op == "logout" {
		// Commit bearer revocation first, just as EndSession does. Two callers
		// presenting opposite bearer/refresh pairs never hold opposing locks.
		spent, err := q.spendBearer(r, bearer(r))
		if err != nil {
			return nil, err
		}
		q.spentBearer = spent
		return run(q)
	}
	if op == "refresh" {
		if err := q.prepareRefresh(r, q.refreshHash()); err != nil {
			return nil, err
		}
	}
	return q.transact(func() (*web.Response, error) {
		if gate != public {
			if res, err := q.authorize(gate, confirmed); err != nil || res != nil {
				return res, err
			}
			if res, err := q.throttle(op); err != nil || res != nil {
				return res, err
			}
		}
		return run(q)
	})
}

func (q *request) transact(run func() (*web.Response, error)) (*web.Response, error) {
	var res *web.Response
	err := q.withTransaction(q.r, func() error {
		var err error
		res, err = run()
		return err
	})
	if err != nil {
		return nil, err
	}
	return res, err
}

func (q *request) withTransaction(ctx context.Context, run func() error) error {
	return q.runTransaction(ctx, q.begin, run)
}

func (q *request) runTransaction(ctx context.Context, begin func(context.Context) (*repository, error), run func() error) (err error) {
	tx, err := begin(ctx)
	if err != nil {
		return err
	}
	defer func() {
		// Preserve both failures. A failed rollback rules out a safe retry.
		if rollbackErr := tx.Rollback(); rollbackErr != nil {
			err = errors.Join(err, rollbackErr)
		}
	}()
	q.tx = tx
	q.now = q.Server.now().Unix()
	if err = run(); err != nil {
		return err
	}
	// Expected refusals (notably reuse) must commit security state.
	if err = tx.Commit(); err != nil {
		return err
	}
	q.tx = nil
	if !q.hasAfterCommitWork() {
		return nil
	}
	if q.db.InTransaction() {
		// Releasing a savepoint leaves the caller free to roll back. Capture
		// just this batch before another operation can reuse the request.
		pending := request{Server: q.Server, events: q.events, frameworkEvents: q.frameworkEvents, after: q.after}
		q.events, q.frameworkEvents, q.after = nil, nil, nil
		return q.afterDatabaseCommit(ctx, pending.afterCommit)
	}
	return q.afterCommit(ctx)
}

// An outer transaction can outlive the HTTP request. Once the write is
// durable, finish its side effects with the same application context and
// an independent deadline, even if the request has already ended.
func (s *Server) afterDatabaseCommit(ctx context.Context, run func(context.Context) error) error {
	return db.AfterCommit(s.db.Context(ctx), func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		return run(ctx)
	})
}

func (q *request) afterCommit(ctx context.Context) error {
	q.flush(ctx)
	q.events, q.frameworkEvents = nil, nil
	if after := q.after; after != nil {
		q.after = nil
		return after(ctx)
	}
	return nil
}

// loadSession binds the token to its current account and grant. Only
// authentication and explicit claims consume the first-use window.
func (q *request) loadSession(claim bool) (bool, error) {
	c := q.claims
	var err error
	q.a, err = bySubject(q.tx, c.Subject)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if c.external {
		return q.loadExternalSession()
	}
	f, err := q.cfg.RefreshTokens.FindFamilyForUpdate(q.tx.ctx, q.cfg.Guard, c.Family)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// Recheck shared revocations and deadlines after waiting for both
	// locks, including on the second pass after password verification.
	if denied, err := q.deniedByStore(q.tx.ctx, c.ID, c.Family); err != nil || denied {
		return false, err
	}
	q.now = q.Server.now().Unix()
	if f.ID != c.Family || f.GuardName != q.cfg.Guard || f.Revoked != nil || f.Expires < q.now || f.UserID != q.a.id || c.ExpiresAt.Unix()+q.cfg.Leeway <= q.now {
		return false, nil
	}
	// A custom issuer can omit pin on a locally pinned family. Recover
	// the restriction from the locked row, never a broader or different
	// scope. Keep the verifier's original claims immutable.
	effectivePin := c.Pinned || f.Scope != nil && !c.hasPin
	if !matchesGrant(f.Scope, effectivePin, c.Scope) {
		return false, nil
	}
	revoked, err := q.cfg.RefreshTokens.Revoked(q.tx.ctx, q.cfg.Guard, c.Family, q.bucket(c.ID), q.now)
	if revoked || err != nil {
		return false, err
	}
	if claim {
		if ok, err := q.claim(&f); !ok || err != nil {
			return false, err
		}
	}
	q.f = &f
	return true, nil
}

func (q *request) checkAccess(gate string) (*AuthError, error) {
	ok, err := q.loadSession(true)
	if err != nil {
		return nil, err
	}
	if !ok {
		return unauthenticatedError(), nil
	}
	c := q.claims
	if gate != signed && (gate == AbilityAccountDelete || !q.cfg.DisableAuthGates) && q.pinned() && !AbilitiesFromScope(c.Scope).Can(gate) {
		q.record(Event{Kind: TokenAbilityDenied, Ability: gate, Required: []string{gate}})
		return &AuthError{Status: 403, Message: "Insufficient scope.", Ability: gate}, nil
	}
	return nil, nil
}

func (q *request) authorize(gate string, confirmed bool) (*web.Response, error) {
	refusal, err := q.checkAccess(gate)
	if err != nil {
		return nil, err
	}
	if refusal != nil {
		return refusal.response(), nil
	}
	if confirmed {
		return q.confirmed(q.a.id)
	}
	return nil, nil
}

func (q *request) pinned() bool {
	return q.claims.Pinned || q.f != nil && q.f.Scope != nil
}

func (q *request) principal() Principal {
	p := q.identity()
	p.verifiedClaims = q.claims
	p.verifiedID = q.a.id
	p.storedPin = q.pinned()
	p.FamilyID, p.Pinned, p.Abilities = q.claims.Family, p.storedPin, AbilitiesFromScope(q.claims.Scope)
	return p
}
func (q *request) identity() Principal {
	return Principal{server: q.Server, Guard: q.cfg.Guard, ID: q.a.id, Subject: q.a.subject, Email: q.a.email, Username: q.a.username, Name: q.a.name, Verified: q.a.verified}
}

func (q *request) hasAfterCommitWork() bool {
	return q.after != nil || len(q.events) != 0 || len(q.frameworkEvents) != 0
}
