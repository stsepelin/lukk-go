package lukk

import (
	"context"
	"maps"
	"reflect"
	"strconv"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/web"
)

// VerifiedToken is a snapshot of a bearer grant for the current request.
// Only the guard and public identifiers are suitable for automatic responses.
type VerifiedToken struct {
	Guard, Subject, FamilyID string
	Assumed                  bool          `json:"-"` // True only for a grant supplied by Server.ActingAs.
	Abilities                Abilities     `json:"-"`
	Claims                   *AccessClaims `json:"-"`
}

type tokenKey struct {
	app  *Guards
	pool *db.DB
}

func (s *Server) tokenKey() tokenKey {
	if s.registry != nil {
		return tokenKey{app: s.registry}
	}
	return tokenKey{pool: s.db}
}

// WithVerifiedToken remembers a successfully authenticated principal on a
// derived context. It neither changes Laravel's user nor authenticates an
// assumed principal. The parent and sibling requests keep their own grants.
func WithVerifiedToken(ctx context.Context, p *Principal) context.Context {
	if p == nil || p.server == nil || p.verifiedClaims == nil {
		return ctx
	}
	return rememberToken(ctx, p.server.tokenKey(), p)
}

func rememberToken(ctx context.Context, key any, p *Principal) context.Context {
	previous, _ := ctx.Value(key).(map[string]Principal)
	tokens := maps.Clone(previous)
	if tokens == nil {
		tokens = make(map[string]Principal)
	}
	// The caller can edit a Principal's exported fields. Keep only the
	// identity and claims saved when the guard actually verified the token.
	tokens[p.server.GuardName()] = Principal{server: p.server, verifiedClaims: p.verifiedClaims, assumedClaims: p.assumedClaims, verifiedID: p.verifiedID}
	return context.WithValue(ctx, key, tokens)
}

// RecordToken follows auth.Via on routes that need per-guard token lookup.
// Server.Protect already records its verified principal.
func RecordToken() web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		return next(r.WithContext(WithVerifiedToken(r.Context(), requestPrincipal(r))))
	})
}

func (p Principal) tokenSnapshot() *VerifiedToken {
	c := p.VerifiedClaims()
	if p.assumedClaims != nil {
		c = new(*p.assumedClaims)
	}
	if c == nil {
		return nil
	}
	return &VerifiedToken{Assumed: p.assumedClaims != nil, Guard: p.server.GuardName(), Subject: c.Subject, FamilyID: c.Family, Abilities: AbilitiesFromScope(c.Scope), Claims: c}
}

type assumedKey struct{ tokenKey }

// ActingAs selects this guard for a derived test request. Its assumed
// grant is visible to policy lookups only when no bearer was recorded.
// It cannot authenticate a session or authorize a confirmation proof.
// Assuming a grant outside a Go test binary panics.
func (s *Server) ActingAs(r *web.Request, p Principal) *web.Request {
	ctx := r.Context()
	if current := requestPrincipal(r); current != nil && current.verifiedClaims != nil {
		return r
	}
	if real, _ := ctx.Value(s.tokenKey()).(map[string]Principal); len(real) > 0 {
		return r
	}
	if s.registry != nil {
		ctx = context.WithValue(ctx, guardKey{s.registry}, s)
	}
	if p.verifiedClaims != nil {
		return ActingAs(r.WithContext(WithVerifiedToken(ctx, &p)), p)
	}
	p.server = s
	p.Guard = s.GuardName()
	p = actingPrincipal(p)
	key := assumedKey{s.tokenKey()}
	if p.assumedClaims == nil {
		previous, _ := ctx.Value(key).(map[string]Principal)
		tokens := maps.Clone(previous)
		delete(tokens, s.GuardName())
		ctx = context.WithValue(ctx, key, tokens)
	} else {
		ctx = rememberToken(ctx, key, &p)
	}
	return r.WithContext(auth.WithUser(ctx, &p))
}

func (s *Server) tokens(ctx context.Context) map[string]Principal {
	key := s.tokenKey()
	tokens, _ := ctx.Value(key).(map[string]Principal)
	if len(tokens) == 0 {
		tokens, _ = ctx.Value(assumedKey{key}).(map[string]Principal)
	}
	return tokens
}

// TokenForGuard selects only the named guard, with no fallback.
func (s *Server) TokenForGuard(ctx context.Context, name string) *VerifiedToken {
	tokens := s.tokens(ctx)
	return tokens[name].tokenSnapshot()
}

// CurrentToken prefers this guard. A single token is unambiguous when no
// token was recorded for this guard. For a required audience use TokenForGuard.
func (s *Server) CurrentToken(ctx context.Context) *VerifiedToken {
	return s.selectToken(ctx, nil)
}

// TokenForUser also checks the model type and identifier. When several
// guards authenticated the same account only the active one can answer.
func (s *Server) TokenForUser(ctx context.Context, user auth.Authenticatable) *VerifiedToken {
	if user == nil {
		return nil
	}
	value := reflect.ValueOf(user)
	if value.Kind() == reflect.Pointer && value.IsNil() {
		return nil
	}
	return s.selectToken(ctx, user)
}

func (s *Server) selectToken(ctx context.Context, user auth.Authenticatable) *VerifiedToken {
	tokens := s.tokens(ctx)
	var only Principal
	matches := 0
	for name, p := range tokens {
		if user != nil && !p.matchesModel(s, user) {
			continue
		}
		if name == s.GuardName() {
			return p.tokenSnapshot()
		}
		only = p
		matches++
	}
	if matches != 1 {
		return nil
	}
	return only.tokenSnapshot()
}

func (p Principal) matchesModel(active *Server, user auth.Authenticatable) bool {
	// Identical Go model types and primary keys can live on different
	// connections. Never infer a grant across those stores.
	if p.server.cfg.Connection != active.cfg.Connection || p.server.db.Pool() != active.db.Pool() {
		return false
	}
	typ := reflect.Indirect(reflect.ValueOf(user)).Type()
	if host, ok := p.server.cfg.Users.(hostAccounts); ok {
		store := host.hostStore()
		if other, ok := active.cfg.Users.(hostAccounts); ok {
			if current := other.hostStore(); current.model == store.model && current != store {
				return false
			}
		}
		return typ == store.model && user.AuthIdentifier() == p.grantClaims().Subject
	}
	return typ == reflect.TypeFor[models.User]() && user.AuthIdentifier() == strconv.FormatInt(p.verifiedID, 10)
}

// TokenAbilities returns an empty grant outside an authenticated request.
func (s *Server) TokenAbilities(ctx context.Context, user auth.Authenticatable) Abilities {
	if token := s.TokenForUser(ctx, user); token != nil {
		return token.Abilities
	}
	return nil
}
