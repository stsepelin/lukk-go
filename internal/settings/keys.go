package settings

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/golang-jwt/jwt/v5"
	"github.com/youmark/pkcs8"
)

// KeyPEM reads a setting that may hold a path or the block itself. Do not include its
// value in errors, even when malformed input looks like a filename.
func KeyPEM(name, value string) ([]byte, error) {
	if value == "" {
		return nil, fmt.Errorf("%s is required", name)
	}
	if strings.Contains(value, "-----BEGIN ") {
		return []byte(value), nil
	}
	path := strings.TrimPrefix(value, "@")
	if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
		if data, err := os.ReadFile(path); err == nil {
			return data, nil
		}
	}
	return nil, fmt.Errorf("cannot read %s", name)
}

// SigningKey resolves the configured signing material once, at startup.
// The lookup distinguishes omitted settings from explicitly empty values.
func SigningKey(algorithm string, lookup func(string) (string, bool)) (any, error) {
	switch algorithm {
	case "HS256", "HS384", "HS512":
		secret, _ := lookup("LUKK_SECRET")
		return []byte(secret), nil
	case "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		// An omitted ID uses the default. An explicitly empty one cannot
		// identify an asymmetric signing key in a verification set.
		if kid, set := lookup("LUKK_ACTIVE_KID"); set && kid == "" {
			return nil, errors.New("LUKK_ACTIVE_KID must not be empty for asymmetric signing")
		}
	default:
		return nil, errors.New("unsupported LUKK_ALGORITHM")
	}
	privateSource, _ := lookup("LUKK_PRIVATE_KEY")
	private, err := KeyPEM("LUKK_PRIVATE_KEY", privateSource)
	if err != nil {
		return nil, err
	}
	var signer crypto.Signer
	if block, _ := pem.Decode(private); block != nil && block.Type == "ENCRYPTED PRIVATE KEY" {
		passphrase, _ := lookup("LUKK_KEY_PASSPHRASE")
		signer, err = decryptSigningKey(block.Bytes, passphrase, algorithm)
		if err != nil {
			return nil, err
		}
	} else if strings.HasPrefix(algorithm, "ML-DSA-") {
		signer, err = mlDSAPrivate(block, algorithm)
	} else if strings.HasPrefix(algorithm, "RS") {
		signer, err = jwt.ParseRSAPrivateKeyFromPEM(private)
	} else {
		signer, err = jwt.ParseECPrivateKeyFromPEM(private)
	}
	if err != nil {
		return nil, errors.New("invalid LUKK_PRIVATE_KEY for configured algorithm")
	}
	publicSource, _ := lookup("LUKK_PUBLIC_KEY")
	if publicSource == "" {
		return signer, nil
	}
	public, err := KeyPEM("LUKK_PUBLIC_KEY", publicSource)
	if err != nil {
		return nil, err
	}
	var key interface{ Equal(crypto.PublicKey) bool }
	if strings.HasPrefix(algorithm, "RS") {
		key, err = jwt.ParseRSAPublicKeyFromPEM(public)
	} else if strings.HasPrefix(algorithm, "ML-DSA-") {
		key, err = MLDSAPublic(public, algorithm)
	} else {
		key, err = jwt.ParseECPublicKeyFromPEM(public)
	}
	if err != nil || !key.Equal(signer.Public()) {
		return nil, errors.New("LUKK_PUBLIC_KEY must match the signing key")
	}
	return signer, nil
}

// ErrEncryptedKey does not include any supplied key material.
var ErrEncryptedKey = errors.New("cannot decrypt LUKK_PRIVATE_KEY for configured algorithm, check LUKK_KEY_PASSPHRASE")

func decryptSigningKey(der []byte, password, algorithm string) (signer crypto.Signer, err error) {
	if password == "" {
		return nil, ErrEncryptedKey
	}
	// The PKCS#8 decoder passes the IV and ciphertext to crypto/cipher,
	// which panics on invalid lengths. Treat these as configuration errors.
	defer func() {
		if recover() != nil {
			signer, err = nil, ErrEncryptedKey
		}
	}()
	key, err := pkcs8.ParsePKCS8PrivateKey(der, []byte(password))
	if err != nil {
		return nil, ErrEncryptedKey
	}
	switch k := key.(type) {
	case *mldsa.PrivateKey:
		if k.PublicKey().Parameters().String() == algorithm {
			return k, nil
		}
	case *rsa.PrivateKey:
		if strings.HasPrefix(algorithm, "RS") {
			return k, nil
		}
	case *ecdsa.PrivateKey:
		if strings.HasPrefix(algorithm, "ES") {
			return k, nil
		}
	}
	return nil, ErrEncryptedKey
}
