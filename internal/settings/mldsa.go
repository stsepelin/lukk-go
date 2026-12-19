package settings

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
)

var errMLDSA = errors.New("invalid ML-DSA key or parameter set")

func mlDSAPrivate(block *pem.Block, alg string) (*mldsa.PrivateKey, error) {
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errMLDSA
	}
	key, _ := x509.ParsePKCS8PrivateKey(block.Bytes)
	k, ok := key.(*mldsa.PrivateKey)
	if !ok || k.PublicKey().Parameters().String() != alg {
		return nil, errMLDSA
	}
	return k, nil
}

// MLDSAPublic decodes a SubjectPublicKeyInfo and pins its RFC 9881 OID.
func MLDSAPublic(data []byte, alg string) (*mldsa.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errMLDSA
	}
	key, _ := x509.ParsePKIXPublicKey(block.Bytes)
	k, ok := key.(*mldsa.PublicKey)
	if !ok || k.Parameters().String() != alg {
		return nil, errMLDSA
	}
	return k, nil
}
