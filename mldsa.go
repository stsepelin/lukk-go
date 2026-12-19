package lukk

import (
	"crypto/mldsa"
	"crypto/rand"

	"github.com/golang-jwt/jwt/v5"
)

// RFC 9964 uses pure ML-DSA over the JWS signing input with an empty context.
// Keep each parameter set distinct in the JWT registry and in rotated key sets.
type mlDSAMethod struct{ mldsa.Parameters }

func init() {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		jwt.RegisterSigningMethod(params.String(), func() jwt.SigningMethod { return mlDSAMethod{params} })
	}
}

func (m mlDSAMethod) Alg() string { return m.String() }

func (m mlDSAMethod) Sign(input string, key any) ([]byte, error) {
	sk, ok := key.(*mldsa.PrivateKey)
	if !ok || !validMLDSAPrivate(sk) || sk.PublicKey().Parameters() != m.Parameters {
		return nil, jwt.ErrInvalidKey
	}
	return sk.Sign(rand.Reader, []byte(input), nil)
}

func (m mlDSAMethod) Verify(input string, sig []byte, key any) error {
	pk, ok := key.(*mldsa.PublicKey)
	if !ok || !validMLDSAPublic(pk) || pk.Parameters() != m.Parameters {
		return jwt.ErrInvalidKey
	}
	return mldsa.Verify(pk, []byte(input), sig, nil)
}

// The zero values have no parameter set. Asking them for one panics.
func validMLDSAPrivate(k *mldsa.PrivateKey) bool { return k != nil && *k != (mldsa.PrivateKey{}) }
func validMLDSAPublic(k *mldsa.PublicKey) bool   { return k != nil && *k != (mldsa.PublicKey{}) }
