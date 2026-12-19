package lukk

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"errors"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"go.laravel.com/web"
)

// AccessClaims holds verified standard and application claims from a Lukk JWT.
type AccessClaims = claims

// Denylist checks revocation for the presented token and its entire family.
// Return an error if the authoritative store cannot be consulted.
type Denylist interface {
	Revoked(ctx context.Context, tokenID, familyID string) (bool, error)
}

type TokenVerifier interface {
	Verify(ctx context.Context, raw string) (*AccessClaims, error)
}

// Verifier validates access tokens without holding an issuer's private key.
// The caller supplies the same revocation store as the issuing service.
type Verifier struct {
	validator *Server
	denies    Denylist
}

func NewVerifier(issuer, audience string, keys map[string]any, denies Denylist) (*Verifier, error) {
	return NewVerifierWithLeeway(issuer, audience, keys, denies, 5*time.Second)
}

// NewVerifierWithLeeway sets the clock tolerance for a public-key verifier.
// Match the issuer's leeway so a token cannot outlive its revocation marker.
func NewVerifierWithLeeway(issuer, audience string, keys map[string]any, denies Denylist, leeway time.Duration) (*Verifier, error) {
	return NewVerifierWithConfig(VerifierConfig{Issuer: issuer, Audience: audience, Keys: keys, Denylist: denies, Leeway: leeway})
}

// VerifierConfig pins a public-key algorithm and clock tolerance. A zero
// Leeway requests exact expiry. HMAC secrets and private keys are refused.
type VerifierConfig struct {
	Issuer, Audience, Algorithm string
	Keys                        map[string]any
	Denylist                    Denylist
	Leeway                      time.Duration
}

func NewVerifierWithConfig(cfg VerifierConfig) (*Verifier, error) {
	leeway := cfg.Leeway
	if leeway < 0 || leeway > 300*time.Second || leeway%time.Second != 0 {
		return nil, errors.New("verifier leeway must be 0 to 300 whole seconds")
	}
	cfg.Audience = normalizedAudience(cfg.Audience)
	if cfg.Issuer == "" || cfg.Audience == "" || len(cfg.Keys) == 0 || missingProvider(cfg.Denylist) {
		return nil, errors.New("issuer, audience, public keys and denylist required")
	}
	s := &Server{cfg: Config{Issuer: cfg.Issuer, Audience: cfg.Audience, Leeway: int64(leeway / time.Second)}, now: time.Now, keys: map[string]any{}}
	for kid, key := range cfg.Keys {
		method, err := publicMethod(key, cfg.Algorithm)
		if err != nil {
			return nil, err
		}
		if kid == "" || s.method != nil && method != s.method {
			return nil, errors.New("expected named public keys of one algorithm")
		}
		s.method = method
		s.keys[kid] = key
	}
	return &Verifier{s, cfg.Denylist}, nil
}

func publicMethod(key any, algorithm string) (jwt.SigningMethod, error) {
	var method jwt.SigningMethod
	switch k := key.(type) {
	case *mldsa.PublicKey:
		if validMLDSAPublic(k) {
			method = mlDSAMethod{k.Parameters()}
		}
	case *rsa.PublicKey:
		if k != nil && k.N != nil && k.N.Sign() > 0 && k.N.BitLen() >= 2048 && k.E >= 3 && k.E%2 == 1 {
			switch algorithm {
			case "", "RS256":
				method = jwt.SigningMethodRS256
			case "RS384":
				method = jwt.SigningMethodRS384
			case "RS512":
				method = jwt.SigningMethodRS512
			}
		}
	case *ecdsa.PublicKey:
		if k != nil && k.X != nil && k.Y != nil {
			switch k.Curve {
			case elliptic.P256():
				method = jwt.SigningMethodES256
			case elliptic.P384():
				method = jwt.SigningMethodES384
			case elliptic.P521():
				method = jwt.SigningMethodES512
			}
			if method != nil && !k.Curve.IsOnCurve(k.X, k.Y) {
				method = nil
			}
		}
	}
	if method == nil || algorithm != "" && method.Alg() != algorithm {
		return nil, errors.New("invalid verification key or algorithm mismatch")
	}
	return method, nil
}

// JWKS publishes the verification set without requiring a signing service.
func (v *Verifier) JWKS(r *web.Request) *web.Response { return v.validator.JWKS(r) }

func (v *Verifier) Verify(ctx context.Context, raw string) (*AccessClaims, error) {
	c := v.validator.parse(raw)
	if c == nil {
		return nil, nil
	}
	revoked, err := v.denies.Revoked(ctx, c.ID, c.Family)
	if err != nil || revoked {
		return nil, err
	}
	return c, nil
}

// Revoked checks the writer. Local family IDs must still exist, even
// after erasure or pruning. External tokens use the denylist directly.
func (s *Server) Revoked(ctx context.Context, jti, fid string) (bool, error) {
	if denied, err := s.deniedByStore(s.db.Writer().Context(ctx), jti, fid); err != nil || denied {
		return denied, err
	}
	local, err := s.localOrigin(ctx, fid)
	if err != nil {
		return false, err
	}
	if !local && !s.cfg.LocalSessionsOnly && s.cfg.TokenVerifier == nil {
		return s.externalRevoked(s.db.Context(ctx), jti, fid, s.now().Unix())
	}
	return s.cfg.RefreshTokens.Revoked(s.db.Context(ctx), s.cfg.Guard, fid, s.bucket(jti), s.now().Unix())
}

// Verify checks local ownership, grant and revocation without claiming the session.
func (s *Server) Verify(ctx context.Context, raw string) (*AccessClaims, error) {
	q, err := s.sessionForToken(ctx, raw, false)
	if q == nil {
		return nil, err
	}
	return q.claims, nil
}

// ClaimSession authenticates a bearer and enforces the first-use window.
// A refused session returns a nil principal. Storage failures return an error.
func (s *Server) ClaimSession(ctx context.Context, raw string) (*Principal, error) {
	q, err := s.sessionForToken(ctx, raw, true)
	if q == nil {
		return nil, err
	}
	p := q.principal()
	return &p, nil
}

func (s *Server) sessionForToken(ctx context.Context, raw string, claim bool) (*request, error) {
	c, err := s.verifyAccess(ctx, raw, true)
	if err != nil || c == nil {
		return nil, err
	}
	q := &request{Server: s, claims: c}
	var ok bool
	err = q.withTransaction(ctx, func() error {
		var err error
		ok, err = q.loadSession(claim)
		return err
	})
	if !ok || err != nil {
		return nil, err
	}
	return q, nil
}

func (s *Server) RevokeSession(ctx context.Context, familyID string) error {
	if familyID == "" {
		return nil
	}
	local, err := s.localOrigin(ctx, familyID)
	if err != nil {
		return err
	}
	if !local {
		return s.denyExternalFamily(ctx, familyID, 0)
	}
	if err := s.publishRevocation(s.db.Context(ctx), familyID, 0); err != nil {
		return err
	}
	return s.cfg.RefreshTokens.RevokeFamily(s.db.Context(ctx), s.cfg.Guard, familyID, s.now().Unix())
}
func (s *Server) RevokeSessions(ctx context.Context, id int64, except string) error {
	return s.revokeSessions(ctx, id, "", except)
}

// RevokeSessionsForSubject revokes all families for a public identity on
// this guard. Pass an empty exception to revoke the current family too.
func (s *Server) RevokeSessionsForSubject(ctx context.Context, subject, except string) error {
	return s.revokeSessions(ctx, 0, subject, except)
}

func (s *Server) revokeSessions(ctx context.Context, id int64, subject, except string) error {
	q := request{Server: s}
	return q.withAccount(ctx, id, subject, func() error {
		return q.revokeFamilies(except)
	})
}

// verifyAccess is the only inbound access-token verification entry point.
// Custom verifiers authenticate the signature and token type. Lukk retains
// issuer, audience, time, guard, family and scope checks.
func (s *Server) verifyAccess(ctx context.Context, raw string, session bool) (*claims, error) {
	if len(raw) == 0 || len(raw) > 16384 {
		return nil, nil
	}
	var c *claims
	if verifier := s.cfg.TokenVerifier; verifier != nil {
		verified, err := verifier.Verify(s.db.Writer().Context(ctx), raw)
		if err != nil || verified == nil {
			return nil, err
		}
		validator := jwt.NewValidator(jwt.WithIssuer(s.cfg.Issuer), jwt.WithAudience(s.audiences()...), jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithTimeFunc(s.now), jwt.WithLeeway(s.Leeway()))
		for _, date := range []*jwt.NumericDate{verified.IssuedAt, verified.NotBefore, verified.ExpiresAt} {
			if date != nil && (date.Unix() < 0 || date.After(time.Unix(lastNumericDate, 0))) {
				return nil, nil
			}
		}
		if verified.Subject == "" || validator.Validate(verified) != nil {
			return nil, nil
		}
		// Session origin belongs to this server. Another server may have
		// verified the signature using its own co-issuer policy.
		c = verified.snapshot()
		c.external = false
	} else {
		c = s.parse(raw)
	}
	if c == nil || strings.ContainsRune(c.Subject, 0) || strings.ContainsRune(c.ID, 0) || strings.ContainsRune(c.Family, 0) {
		return nil, nil
	}
	// A trusted co-issuer may omit iat or nbf. Parsing validates either
	// when present. Local and custom-verifier sessions require both.
	if s.cfg.TokenVerifier == nil && (!session || !s.cfg.LocalSessionsOnly) {
		local, err := s.localOrigin(ctx, c.Family)
		if err != nil {
			return nil, err
		}
		c.external = !local
	}
	if session && !c.external && !c.hasLocalClaims() {
		return nil, nil
	}
	if revoked, err := s.deniedByStore(s.db.Writer().Context(ctx), c.ID, c.Family); err != nil || revoked {
		return nil, err
	}
	return c, nil
}
