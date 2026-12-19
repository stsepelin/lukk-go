package lukk

import (
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"

	"go.laravel.com/auth"
	"go.laravel.com/web"
)

// UseGuard selects the guard for downstream middleware and handlers.
// Place it before auth.Via(Authenticate). It does not authenticate by itself.
func UseGuard(name string) web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		ctx, err := WithGuard(r.Context(), name)
		if err != nil {
			return web.Fail(err)
		}
		return next(r.WithContext(ctx))
	})
}

// RequireAbility requires any of the listed abilities, after auth.Via.
func RequireAbility(abilities ...string) web.Middleware { return checkAbilities(anyAbility, abilities) }

// RequireAbilities requires all listed abilities, after auth.Via.
func RequireAbilities(abilities ...string) web.Middleware {
	return checkAbilities(allAbilities, abilities)
}

// RequirePinnedAbility checks only tokens issued with a fixed grant. Use it
// after auth.Via for session-management routes also open to human logins.
// Include AlwaysGate to enforce the check even when DisableAuthGates is set.
func RequirePinnedAbility(abilities ...string) web.Middleware {
	return checkAbilities(pinnedAbility, abilities)
}

type abilityCheck int

const (
	anyAbility abilityCheck = iota
	allAbilities
	pinnedAbility
	AlwaysGate = "!always"
)

// Laravel's typed accessor panics for a different guard model. ID is
// safe even on a bare route. Keep recovery local to the type assertion.
func requestPrincipal(r *web.Request) *Principal {
	if auth.ID(r) == "" {
		return nil
	}
	defer func() { recover() }()
	return r.User[Principal]()
}

func checkAbilities(check abilityCheck, abilities []string) web.Middleware {
	var required []string
	var always bool
	for _, a := range strings.Split(strings.Join(abilities, ","), ",") {
		a = strings.TrimSpace(a)
		if check == pinnedAbility && a == AlwaysGate {
			always = true
		} else if a != "" {
			required = append(required, a)
		}
	}
	canonical, err := scope(required)
	if err != nil {
		panic(err)
	}
	if canonical == "" {
		panic("lukk: at least one valid ability is required")
	}
	required = AbilitiesFromScope(canonical)
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		p := requestPrincipal(r)
		if p == nil && auth.ID(r) == "" {
			return unauthenticated()
		}
		if p == nil || p.grantClaims() != nil && !p.matchesIdentity() {
			return denied(canonical, check == pinnedAbility)
		}
		pinned := p.Pinned
		if p.grantClaims() != nil {
			pinned = p.storedPin
		}
		if check == pinnedAbility && (!pinned || !always && p.server != nil && p.server.cfg.DisableAuthGates) {
			return next(r)
		}
		all := check == allAbilities
		if all && p.CanAll(required...) || !all && p.CanAny(required...) {
			return next(r)
		}
		if c := p.grantClaims(); c != nil {
			q := request{Server: p.server, events: []Event{{Kind: TokenAbilityDenied, Guard: p.Guard, UserID: p.ID, FamilyID: c.Family, Ability: canonical, Required: slices.Clone(required), RequiresAll: all}}}
			q.flush(r)
		}
		return denied(canonical, check == pinnedAbility)
	})
}

func RequireVerifiedEmail() web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		p := requestPrincipal(r)
		if p == nil || p.grantClaims() != nil && !p.matchesIdentity() {
			return unauthenticated()
		}
		if !p.Verified && (p.server == nil || p.server.verifiesEmail()) {
			return message(409, "Your email address is not verified.")
		}
		return next(r)
	})
}

func (q *request) confirmed(uid int64) (*web.Response, error) {
	refusal, err := q.checkProof(uid, q.r.Header.Get(q.cfg.ConfirmationHeader))
	if refusal != nil {
		return refusal.response(), err
	}
	return nil, err
}

func (q *request) checkProof(uid int64, token string) (*AuthError, error) {
	proof, err := getChallenge(q.tx, "confirmation", token, q.now, false)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if proof.userID == nil || *proof.userID != uid {
		return &AuthError{Status: 423, Message: "This action requires confirmation."}, nil
	}
	if !proof.matches(q.Server, uid, q.claims) {
		return &AuthError{Status: 423, Message: "This confirmation belongs to a different session.", Reason: "confirmation_session_mismatch"}, nil
	}
	return nil, nil
}

// RequireConfirmation checks a session-bound proof after auth.Via.
func RequireConfirmation() web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		p := requestPrincipal(r)
		if p == nil || p.verifiedClaims == nil {
			return unauthenticated()
		}
		// Use the very guard that authenticated the request. Standalone
		// routers do not have a Laravel service container.
		if !p.matchesIdentity() {
			return unauthenticated()
		}
		q := request{Server: p.server, r: r, claims: p.verifiedClaims}
		var res *web.Response
		err := q.withTransaction(r, func() error {
			var err error
			res, err = q.confirmed(p.ID)
			return err
		})
		if err != nil {
			return web.Fail(err)
		}
		if res != nil {
			return res
		}
		return next(r)
	})
}

// ActingAs supplies a Laravel Go test user. An explicit grant, including
// an empty one, simulates a pinned token. Use Server.ActingAs for guard
// selection and request-scoped token lookup. Assuming a grant outside
// a Go test binary panics.
func ActingAs(r *web.Request, p Principal) *web.Request {
	if current := requestPrincipal(r); current != nil && current.verifiedClaims != nil {
		return r
	}
	p = actingPrincipal(p)
	return r.WithContext(auth.WithUser(r, &p))
}

func actingPrincipal(p Principal) Principal {
	if p.verifiedClaims != nil {
		return p
	}
	p.assumedClaims = nil
	if p.Abilities != nil {
		value, err := assumedScope(p.Abilities, testing.Testing())
		if err != nil {
			panic(err)
		}
		p.Abilities = AbilitiesFromScope(value)
		p.Pinned = true
		p.FamilyID = "lukk-acting-as"
		if p.server != nil {
			p.assumedClaims = &claims{Family: p.FamilyID, Pinned: true, Scope: value}
			p.assumedClaims.Subject = p.AuthIdentifier()
			p.verifiedID = p.ID
			p.storedPin = true
		}
	}
	return p
}

// Match the test-only guard on PHP's VerifiedToken::assume. Rely on the
// Go test runner, not a mutable application or environment setting.
func assumedScope(abilities Abilities, runningTests bool) (string, error) {
	if !runningTests {
		return "", errors.New("Lukk ActingAs with explicit abilities is only available in a Go test binary")
	}
	return abilities.Scope()
}
