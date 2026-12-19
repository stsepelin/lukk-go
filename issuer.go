package lukk

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// TokenIssuer handles signing and opaque refresh secrets. The service builds
// the claims and scopes the refresh input to the guard before hashing it.
// Implementations must not log token material. Generate at least 32 random
// bytes per secret and use unpadded URL-safe encoding.
type TokenIssuer interface {
	AccessToken(context.Context, TokenContext, *jwt.Token) (string, error)
	NewRefreshSecret() (string, error)
	Hash(guardedSecret string) [32]byte
}

// JWTIssuer uses the algorithm selected by the server, crypto/rand and SHA-256.
// Embed it to replace individual operations.
type JWTIssuer struct {
	SigningKey any `json:"-"`
}

func (i JWTIssuer) AccessToken(_ context.Context, _ TokenContext, t *jwt.Token) (string, error) {
	return t.SignedString(i.SigningKey)
}
func (JWTIssuer) NewRefreshSecret() (string, error) {
	var raw [32]byte
	rand.Read(raw[:])
	return hex.EncodeToString(raw[:]), nil
}
func (JWTIssuer) Hash(input string) [32]byte { return sha256.Sum256([]byte(input)) }

func (s *Server) refreshDigest(raw string) []byte {
	hash := s.issuer.Hash(s.guardKey(raw))
	return hash[:]
}

var refreshFormat = regexp.MustCompile(`^[A-Za-z0-9_-]{43,512}$`)

func (s *Server) signToken(ctx context.Context, tc TokenContext, t *jwt.Token) (string, error) {
	// Save the exact header and claims before handing control to an extension.
	var expected string
	if s.cfg.TokenIssuer != nil {
		input, err := t.SigningString()
		if err != nil {
			return "", err
		}
		expected = input + "."
	}
	raw, err := s.issuer.AccessToken(ctx, tc, t)
	if err != nil {
		return "", err
	}
	if len(raw) > 16384 {
		return "", errors.New("access token too large")
	}
	if expected != "" && (!strings.HasPrefix(raw, expected) || s.verify(raw) == nil) {
		return "", errors.New("token issuer changed the signing input or returned an invalid signature")
	}
	return raw, nil
}
