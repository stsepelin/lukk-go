package lukk

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"strings"
)

type mintData struct {
	TokenContext
	derived     *string
	legacyScope any
	extra       map[string]any
}

func (s *Server) resolveMint(ctx context.Context, id int64, fid string, pinned bool) (*mintData, error) {
	subject, err := s.subjectFor(ctx, id)
	if err != nil {
		return nil, err
	}
	m := &mintData{TokenContext: TokenContext{Subject: subject, Guard: s.cfg.Guard, UserID: id, FamilyID: fid, Pinned: pinned}}
	m.derived, err = s.derivedScope(ctx, m.TokenContext)
	if err != nil {
		return nil, err
	}
	extra, err := s.customClaims(ctx, m.TokenContext)
	if err != nil {
		return nil, err
	}
	if len(extra) != 0 {
		m.merge(extra)
	}
	return m, nil
}

func (s *Server) derivedScope(ctx context.Context, token TokenContext) (*string, error) {
	if token.Pinned || s.cfg.Hooks.AbilitiesUsing == nil {
		return nil, nil
	}
	grants, err := s.cfg.Hooks.AbilitiesUsing(ctx, token)
	if err != nil {
		return nil, err
	}
	value, err := scope(grants)
	if err != nil {
		return nil, err
	}
	return &value, nil
}

func (s *Server) customClaims(ctx context.Context, token TokenContext) (map[string]any, error) {
	if fn := s.cfg.Hooks.TokenClaimsUsing; fn != nil {
		return fn(ctx, token)
	}
	return nil, nil
}

// policyAccount resolves the same identity as issuance. These lookups are
// for trusted application code and do not authenticate a token or a family.
func (s *Server) policyAccount(ctx context.Context, token *TokenContext) (string, error) {
	if token.Guard != "" && token.Guard != s.cfg.Guard {
		return "", errors.New("token context belongs to a different guard")
	}
	token.Guard = s.cfg.Guard
	if token.UserID == 0 {
		id, err := s.resolveSubject(ctx, token.Subject)
		if err != nil {
			return "", err
		}
		token.UserID = id
	} else {
		subject, err := s.subjectFor(ctx, token.UserID)
		if err != nil {
			return "", err
		}
		if token.Subject != "" && token.Subject != subject {
			return "", sql.ErrNoRows
		}
		token.Subject = subject
	}
	user, err := s.cfg.Users.FindByID(ctx, token.UserID)
	if err != nil {
		return "", err
	}
	if user.ID != token.UserID {
		return "", sql.ErrNoRows
	}
	return user.Scope, nil
}

// CustomClaimsFor returns the application's proposed claims before the issuer
// filters reserved names. Supply a local UserID or a canonical public Subject.
func (s *Server) CustomClaimsFor(ctx context.Context, token TokenContext) (map[string]any, error) {
	ctx = s.db.Within(ctx).Writer().Context(ctx)
	if _, err := s.policyAccount(ctx, &token); err != nil {
		return nil, err
	}
	claims, err := s.customClaims(ctx, token)
	if err != nil {
		return nil, err
	}
	out := make(map[string]any, len(claims))
	maps.Copy(out, claims)
	return out, nil
}

// AbilitiesFor resolves a derived grant without issuing a token. Nil means
// abilities are disabled. An enabled guard can return a non-nil empty grant.
// For an existing token, especially a pinned grant, use TokenAbilities.
func (s *Server) AbilitiesFor(ctx context.Context, token TokenContext) (Abilities, error) {
	if token.Pinned {
		return nil, errors.New("pinned abilities cannot be derived")
	}
	ctx = s.db.Within(ctx).Writer().Context(ctx)
	stored, err := s.policyAccount(ctx, &token)
	if err != nil || !s.UsesAbilities() {
		return nil, err
	}
	derived, err := s.derivedScope(ctx, token)
	if err != nil {
		return nil, err
	}
	if derived != nil {
		return AbilitiesFromScope(*derived), nil
	}
	value, err := scope(strings.Split(stored, " "))
	if err != nil {
		return nil, err
	}
	return AbilitiesFromScope(value), nil
}

// A rejected refresh must never invoke user code. The transaction repeats
// the decision under lock, including expiry and revocation since this read.
func (q *request) prepareRefresh(ctx context.Context, hash []byte) error {
	f, parent, err := q.cfg.RefreshTokens.FindByHash(q.db.Writer().Context(ctx), q.cfg.Guard, hash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if f.GuardName != q.cfg.Guard || parent.Family != f.ID {
		return nil
	}
	if rotationFailure(q.now, f.Expires, parent.Rotated, f.Revoked != nil, q.cfg.Grace) != "" || claimExpired(f.Created, q.now, q.cfg.ClaimSeconds, f.Claimed != nil, f.Scope != nil) {
		return nil
	}
	// Only immutable identity and grant fields are used after preflight.
	if f.Scope != nil {
		f.Scope = new(*f.Scope)
	}
	q.refreshSnapshot = &f
	if q.cfg.Hooks.TokenClaimsUsing == nil && q.cfg.Hooks.AbilitiesUsing == nil {
		return nil
	}
	if denied, err := q.deniedByStore(q.db.Writer().Context(ctx), "", f.ID); err != nil || denied {
		return err
	}
	q.mint, err = q.resolveMint(q.db.Writer().Context(ctx), f.UserID, f.ID, f.Scope != nil)
	return err
}
func (q *request) refreshHash() []byte {
	token, ok := q.body["refresh_token"].(string)
	if !ok {
		token = q.cookieToken()
	}
	return q.refreshDigest(token)
}

// RevokeAccess denies just this access token until its expiry, without
// destroying the refresh family. Unknown and expired tokens are a no-op.
// A co-issued token without a jti can only be revoked as a family.
func (s *Server) RevokeAccess(ctx context.Context, token string) error {
	c, err := s.verifyAccess(ctx, token, true)
	if err != nil {
		return err
	}
	if c == nil {
		return nil
	}
	if c.ID == "" {
		return errors.New("access token has no jti, use RevokeSession to revoke the family")
	}
	return s.denyAccess(ctx, c)
}

func (s *Server) denyAccess(ctx context.Context, c *claims) error {
	until := c.ExpiresAt.Add(s.Leeway())
	return s.storeDenial(ctx, s.bucket(c.ID), until.Unix(), func(ctx context.Context) error {
		return s.cfg.Denylist.RevokeToken(ctx, c.ID, until)
	})
}

func (m *mintData) merge(extra map[string]any) {
	if m.extra == nil {
		m.extra = make(map[string]any, len(extra))
	}
	for name, value := range extra {
		if name == "scope" {
			m.legacyScope = value
		} else if !reservedClaim(name) {
			m.extra[name] = value
		}
	}
}

func reservedClaim(name string) bool {
	switch strings.ToLower(name) {
	case "", "iss", "aud", "iat", "jti", "nbf", "exp", "sub", "fid", "amr", "auth_time", "pin", "scope", "guard":
		return true
	}
	return false
}
