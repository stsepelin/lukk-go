//go:build integration && conformance

package lukk

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stsepelin/lukk-go/internal/settings"
	"github.com/youmark/pkcs8"
)

// Reconstruct the synthetic signing and verification sets independently.
// A PHP key, secret, encoded JWT or signature never crosses the fixture boundary.
type tokenCase struct {
	Source, PasswordKind                      string
	Algorithm, Issuer, Audience, Kid, Subject string
	TTL, Leeway                               any
	Claims                                    map[string]any

	Header            map[string]any
	Payload           jwt.MapClaims
	Now               int64
	Kids              []string
	Different, Denied bool

	Headers, Refresh bool
	Public           [][2]string
}

func tokenCaseSigner(t *testing.T, algorithm string) crypto.Signer {
	t.Helper()
	var key crypto.Signer
	var err error
	switch algorithm {
	case "rsa", "RS256":
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	case "prime256v1", "ES256":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "secp384r1":
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "secp521r1":
		key, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	default:
		t.Fatalf("unsupported fixture algorithm %q", algorithm)
	}
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func replayTokenCase(t *testing.T, op string, raw json.RawMessage) any {
	t.Helper()
	data := probeRead[tokenCase](t, raw)
	if op == "tokenKey" {
		return data.key(t)
	}
	if op == "tokenJWKS" {
		return data.jwks(t)
	}
	if op == "tokenMint" && data.Refresh {
		issuer := JWTIssuer{}
		first, err := issuer.NewRefreshSecret()
		if err != nil {
			t.Fatal(err)
		}
		second, err := issuer.NewRefreshSecret()
		if err != nil {
			t.Fatal(err)
		}
		_, err = hex.DecodeString(second)
		return []any{len(second), err == nil && strings.ToLower(second) == second, first != second}
	}
	cfg := testConfig()
	cfg.Issuer, cfg.Audience, cfg.Algorithm, cfg.KeyID = data.Issuer, data.Audience, data.Algorithm, data.Kid
	cfg.AccessTTL = settings.Integer(fmt.Sprint(data.TTL), 900)
	cfg.Leeway = settings.Integer(fmt.Sprint(data.Leeway), 5)
	cfg.NoLeeway = cfg.Leeway == 0
	if !strings.HasPrefix(cfg.Algorithm, "HS") {
		cfg.SigningKey = tokenCaseSigner(t, cfg.Algorithm)
	}
	s, err := configure(cfg)
	if err != nil {
		if op == "tokenVerify" && cfg.Issuer == "" {
			return nil
		}
		t.Fatal(err)
	}
	if op == "tokenMint" {
		m := &mintData{}
		m.merge(data.Claims)
		token, err := s.sign(t.Context(), &account{subject: data.Subject}, &family{ID: "fid", AMR: "pwd"}, s.now().Unix(), m)
		if err != nil || s.verify(token) == nil {
			t.Fatal("minted token failed verification", err)
		}
		parts := strings.Split(token, ".")
		decode := func(part string) object {
			content, err := base64.RawURLEncoding.DecodeString(part)
			if err != nil {
				t.Fatal(err)
			}
			return probeRead[object](t, content)
		}
		h, p := decode(parts[0]), decode(parts[1])
		return []any{h["alg"], h["typ"], h["kid"], p["iss"], p["aud"], p["sub"], p["roles"], p["nbf"] == p["iat"], p["exp"].(float64) - p["iat"].(float64), s.cfg.AccessTTL}
	}
	if op != "tokenVerify" {
		t.Fatal("unexpected token operation", op)
	}
	return data.verify(t, s)
}

func (data tokenCase) verify(t *testing.T, s *Server) any {
	t.Helper()
	denies := newSessionDenylist()
	if data.Denied {
		denies.tokens["jti"] = time.Now().Add(time.Hour)
	}
	v := &Verifier{validator: s, denies: denies}
	signing := s.cfg.SigningKey
	method := jwt.GetSigningMethod(fmt.Sprint(data.Header["alg"]))
	if signer, ok := signing.(crypto.Signer); ok {
		keys := map[string]any{}
		for _, kid := range data.Kids {
			if kid == data.Header["kid"] && !data.Different {
				keys[kid] = signer.Public()
			} else {
				keys[kid] = tokenCaseSigner(t, data.Algorithm).Public()
			}
		}
		var err error
		v, err = NewVerifierWithConfig(VerifierConfig{Issuer: data.Issuer, Audience: data.Audience, Algorithm: data.Algorithm, Keys: keys, Denylist: denies, Leeway: s.Leeway()})
		if err != nil {
			t.Fatal(err)
		}
		if method == jwt.SigningMethodHS256 {
			// Reproduce the PHP algorithm-confusion test with the fresh public key.
			der, err := x509.MarshalPKIXPublicKey(signer.Public())
			if err != nil {
				t.Fatal(err)
			}
			signing = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
		}
	}
	v.validator.now = func() time.Time { return time.Unix(data.Now, 0) }
	raw := "not-a-token"
	if len(data.Header) > 0 {
		if method == nil {
			t.Fatal("unsupported fixture signing method")
		}
		token := jwt.NewWithClaims(method, data.Payload)
		token.Header = data.Header
		var err error
		if method == jwt.SigningMethodNone {
			raw, err = token.SigningString()
			raw += "."
		} else {
			raw, err = token.SignedString(signing)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	claims, err := v.Verify(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if claims == nil {
		return nil
	}
	return claims.Subject
}

func (data tokenCase) jwks(t *testing.T) any {
	t.Helper()
	if data.Headers {
		s, err := configure(testConfig())
		if err != nil {
			t.Fatal(err)
		}
		headers := s.JWKS(nil).Header
		directives := map[string]string{}
		for d := range strings.SplitSeq(headers.Get("Cache-Control"), ",") {
			name, value, _ := strings.Cut(strings.TrimSpace(d), "=")
			directives[name] = value
		}
		_, public := directives["public"]
		return []any{headers.Get("Content-Type"), public, directives["max-age"]}
	}
	keys := map[string]any{}
	for _, descriptor := range data.Public {
		kid, kind := descriptor[0], descriptor[1]
		switch kind {
		case "invalid":
			keys[kid] = nil
		case "secp256k1":
			// Unsupported by the standard library. No named Go curve is available.
			keys[kid] = &ecdsa.PublicKey{}
		default:
			keys[kid] = tokenCaseSigner(t, kind).Public()
		}
	}
	set := publicKeySet(data.Algorithm, keys)
	for _, key := range set {
		for _, name := range []string{"n", "e", "x", "y"} {
			if value, ok := key[name].(string); ok {
				raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
				if err != nil {
					t.Fatal("malformed JWK member", name)
				}
				key[name] = len(raw)
			}
		}
	}
	return set
}

func (data tokenCase) key(t *testing.T) any {
	t.Helper()
	if data.Source == "reuse" {
		cfg := testConfig()
		cfg.Algorithm = data.Algorithm
		kid := ""
		if data.Algorithm != "HS256" {
			cfg.SigningKey = tokenCaseSigner(t, data.Algorithm)
			cfg.KeyID, kid = "active", "active"
		}
		s, err := configure(cfg)
		if err != nil {
			t.Fatal(err)
		}
		before := s.keys[kid]
		for range 2 {
			raw, err := s.sign(t.Context(), &account{subject: "1"}, &family{ID: "fid", AMR: "pwd"}, s.now().Unix(), &mintData{})
			if err != nil || s.verify(raw) == nil {
				t.Fatal("key reuse fixture failed verification")
			}
		}
		if secret, ok := before.([]byte); ok {
			return &secret[0] == &s.keys[kid].([]byte)[0]
		}
		return before == s.keys[kid]
	}
	// Reconstruct only the shape of the selected setting, never its value.
	env := map[string]string{"LUKK_ACTIVE_KID": data.Kid}
	switch data.PasswordKind {
	case "numeric":
		digits, err := rand.Int(rand.Reader, big.NewInt(1<<50))
		if err != nil {
			t.Fatal("numeric passphrase fixture generation failed")
		}
		env["LUKK_KEY_PASSPHRASE"] = digits.String()
	case "text":
		env["LUKK_KEY_PASSPHRASE"] = rand.Text()
	case "empty":
		env["LUKK_KEY_PASSPHRASE"] = ""
	}
	var signer crypto.Signer
	switch data.Source {
	case "missing":
	case "unreadable":
		env["LUKK_PRIVATE_KEY"] = "@" + filepath.Join(t.TempDir(), "absent.pem")
	case "bare", "inline", "encrypted":
		signer = tokenCaseSigner(t, data.Algorithm)
		var der []byte
		var err error
		kind := "PRIVATE KEY"
		if data.Source == "encrypted" {
			der, err = pkcs8.MarshalPrivateKey(signer, []byte(env["LUKK_KEY_PASSPHRASE"]), nil)
			kind = "ENCRYPTED PRIVATE KEY"
		} else {
			der, err = x509.MarshalPKCS8PrivateKey(signer)
		}
		if err != nil {
			t.Fatal("private key fixture generation failed")
		}
		env["LUKK_PRIVATE_KEY"] = string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
		pub, err := x509.MarshalPKIXPublicKey(signer.Public())
		if err != nil {
			t.Fatal("public key fixture generation failed")
		}
		env["LUKK_PUBLIC_KEY"] = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}))
		if data.Source == "bare" {
			env["LUKK_ACTIVE_KID"] = "0"
		}
	default:
		t.Fatal("unsupported key setting fixture")
	}
	key, err := settings.SigningKey(data.Algorithm, func(name string) (string, bool) { value, present := env[name]; return value, present })
	if err != nil {
		switch {
		case strings.Contains(err.Error(), "LUKK_ACTIVE_KID"):
			return "active"
		case strings.Contains(err.Error(), "LUKK_PRIVATE_KEY is required"):
			return "missing"
		case strings.Contains(err.Error(), "cannot read LUKK_PRIVATE_KEY"):
			return "unreadable"
		default:
			return "invalid"
		}
	}
	loaded, ok := key.(interface{ Equal(crypto.PrivateKey) bool })
	if !ok || !loaded.Equal(signer) {
		t.Fatal("signing key changed during loading")
	}
	if data.Source == "bare" {
		return true
	}
	return "loaded"
}

func replayPublicSources(t *testing.T, op string, raw json.RawMessage) any {
	t.Helper()
	signer := tokenCaseSigner(t, "RS256")
	cfg := testConfig()
	cfg.SigningKey = signer
	if op == "missingActive" {
		err := cfg.SetPublicKeys("", map[string]string{"k1": publicPEM(t, signer)})
		return err != nil && strings.Contains(err.Error(), "active")
	}
	sources := map[string]string{}
	for id, kind := range probeRead[map[string]string](t, raw) {
		switch kind {
		case "empty", "unset":
			sources[id] = ""
		case "inline":
			sources[id] = publicPEM(t, signer)
		case "missing":
			sources[id] = "@" + filepath.Join(t.TempDir(), "absent.pem")
		case "unreadable":
			sources[id] = "@" + t.TempDir()
		default:
			t.Fatal("unexpected key source")
		}
	}
	if err := cfg.SetPublicKeys("k1", sources); err != nil {
		t.Fatal(err)
	}
	s, err := configure(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, key := range publicKeySet(s.method.Alg(), s.keys) {
		ids = append(ids, key["kid"].(string))
	}
	return ids
}
