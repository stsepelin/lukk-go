package lukk

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rsa"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stsepelin/lukk-go/internal/settings"
)

// SetPublicKeys loads a named verification set for the configured private
// SigningKey. Sources are inline public PEMs, paths, or @-prefixed paths.
// Missing or unreadable older files are skipped. The active key must be
// present and match the signer. An error leaves the config unchanged.
func (c *Config) SetPublicKeys(active string, sources map[string]string) error {
	if active == "" || !utf8.ValidString(active) {
		return errors.New("active key ID must be non-empty UTF-8")
	}
	var signer any
	switch key := c.SigningKey.(type) {
	case *mldsa.PrivateKey:
		if validMLDSAPrivate(key) {
			signer = key.PublicKey()
		}
	case *rsa.PrivateKey:
		if key != nil {
			signer = &key.PublicKey
		}
	case *ecdsa.PrivateKey:
		if key != nil {
			signer = &key.PublicKey
		}
	}
	method, err := publicMethod(signer, c.Algorithm)
	if err != nil {
		return err
	}
	matches := false
	previous := map[string]any{}
	for _, id := range slices.Sorted(maps.Keys(sources)) {
		data, err := settings.KeyPEM("public key", sources[id])
		if err != nil || len(data) == 0 {
			continue
		}
		if id == "" || !utf8.ValidString(id) {
			return errors.New("invalid public key ID")
		}
		var key interface{ Equal(crypto.PublicKey) bool }
		if strings.HasPrefix(method.Alg(), "RS") {
			key, err = jwt.ParseRSAPublicKeyFromPEM(data)
		} else if strings.HasPrefix(method.Alg(), "ML-DSA-") {
			key, err = settings.MLDSAPublic(data, method.Alg())
		} else {
			key, err = jwt.ParseECPublicKeyFromPEM(data)
		}
		if err != nil {
			return fmt.Errorf("invalid public key for %q", id)
		}
		if _, err = publicMethod(key, method.Alg()); err != nil {
			return err
		}
		if id == active {
			matches = key.Equal(signer)
		} else {
			previous[id] = key
		}
	}
	if !matches {
		return fmt.Errorf("active key %q is missing or does not match the signing key", active)
	}
	c.KeyID, c.Previous = active, previous
	return nil
}
