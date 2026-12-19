//go:build integration

package lukk

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
)

type tokenHeaderCase struct {
	name, header string
	valid        bool
}

func tokenHeaderCases() []tokenHeaderCase {
	return []tokenHeaderCase{
		{"advisory kid", `{"alg":"HS256","typ":"at+jwt","kid":"2024"}`, true},
		{"null kid", `{"alg":"HS256","typ":"at+jwt","kid":null}`, true},
		{"array kid", `{"alg":"HS256","typ":"at+jwt","kid":["2024"]}`, false},
		{"invalid kid", `{"alg":"HS256","typ":"at+jwt","kid":"\ud800"}`, false},
		{"invalid extension", `{"alg":"HS256","typ":"at+jwt","ext":"\udfff"}`, false},
		{"invalid UTF-8", `{"alg":"HS256","typ":"at+jwt","ext":"` + "\xff" + `"}`, false},
		{"valid pair", `{"alg":"HS256","typ":"at+jwt","ext":"\ud83d\ude00"}`, true},
		{"critical extension", `{"alg":"HS256","typ":"at+jwt","kid":"2024","crit":["ext"]}`, false},
		{"different algorithm", `{"alg":"HS384","typ":"at+jwt","kid":"2024"}`, false},
	}
}

// Build the header bytes directly so malformed Unicode reaches the
// verifier without the standard JSON encoder replacing it first.
func signHeaderFixture(t *testing.T, s *Server, header string) string {
	t.Helper()
	payload, err := json.Marshal(object{"iss": s.cfg.Issuer, "aud": s.cfg.Audience, "exp": s.now().Unix() + 120, "sub": "1"})
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	input := encode([]byte(header)) + "." + encode(payload)
	sig, err := s.method.Sign(input, s.cfg.SigningKey)
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + encode(sig)
}

func TestSignedJWTHeaders(t *testing.T) {
	t.Parallel()
	s, err := configure(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range tokenHeaderCases() {
		if valid := s.parse(signHeaderFixture(t, s, tc.header)) != nil; valid != tc.valid {
			t.Errorf("%s accepted=%v", tc.name, valid)
		}
	}
	// A key named with a literal replacement character must never be
	// selected by decoding a broken surrogate as that character.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := testConfig()
	c.SigningKey, c.KeyID = key, "�"
	s, err = configure(c)
	if err != nil {
		t.Fatal(err)
	}
	if s.parse(signHeaderFixture(t, s, `{"alg":"ES256","typ":"at+jwt","kid":"\ufffd"}`)) == nil || s.parse(signHeaderFixture(t, s, `{"alg":"ES256","typ":"at+jwt","kid":"\ud800"}`)) != nil {
		t.Fatal("asymmetric key identity lost")
	}
}

func TestJWKSOmitsInvalidPublicKey(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	previous := key.PublicKey
	v, err := NewVerifier("issuer", "audience", map[string]any{"2024": &key.PublicKey, "old": &previous}, newSessionDenylist())
	if err != nil {
		t.Fatal(err)
	}
	// An application may own the supplied public-key pointers. A stale
	// invalid entry must neither panic during publication nor spoil its peers.
	previous.X = nil
	var set struct {
		Keys []struct{ Kid, Use, Alg string }
	}
	if err := json.Unmarshal(v.JWKS(nil).Body, &set); err != nil || len(set.Keys) != 1 || set.Keys[0].Kid != "2024" || set.Keys[0].Use != "sig" || set.Keys[0].Alg != "ES256" {
		t.Fatal("invalid JWK set", err)
	}
}

// Use actual short coordinates on each supported curve. Random P-256
// and P-384 samples almost always miss the leading-zero boundary.
func TestJWKSPadsShortCoordinates(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		curve elliptic.Curve
		width int
	}{{elliptic.P256(), 32}, {elliptic.P384(), 48}, {elliptic.P521(), 66}} {
		t.Run(tc.curve.Params().Name, func(t *testing.T) {
			params := tc.curve.Params()
			x, y := params.Gx, params.Gy
			for len(x.Bytes()) == tc.width && len(y.Bytes()) == tc.width {
				x, y = tc.curve.Add(x, y, params.Gx, params.Gy)
			}
			pub := &ecdsa.PublicKey{Curve: tc.curve, X: x, Y: y}
			v, err := NewVerifier("issuer", "audience", map[string]any{"ec": pub}, newSessionDenylist())
			if err != nil {
				t.Fatal(err)
			}
			var set struct{ Keys []struct{ Crv, X, Y string } }
			if err := json.Unmarshal(v.JWKS(nil).Body, &set); err != nil || len(set.Keys) != 1 || set.Keys[0].Crv != params.Name {
				t.Fatal("wrong JWK curve", err)
			}
			for _, value := range []string{set.Keys[0].X, set.Keys[0].Y} {
				b, err := base64.RawURLEncoding.Strict().DecodeString(value)
				if err != nil || len(b) != tc.width {
					t.Fatal("short or malformed JWK coordinate", err)
				}
			}
		})
	}
}
