package lukk

import (
	"context"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"maps"
	"math"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"go.laravel.com/str"
	"go.laravel.com/web"
)

type claims struct {
	jwt.RegisteredClaims
	// Set only by the server after verification, never from JWT data.
	external bool
	// The resource reports claim presence even for empty grants. Only
	// Pinned (a literal true) controls authorization.
	hasPin, hasScope bool
	// Extra holds application claims as their original JSON values. Keep
	// them out of automatic responses and event serialization.
	Extra    map[string]json.RawMessage `json:"-"`
	Family   string                     `json:"fid"`
	Scope    string                     `json:"scope,omitempty"`
	Pinned   bool                       `json:"pin,omitempty"`
	AMR      []string                   `json:"amr,omitempty"`
	AuthTime int64                      `json:"auth_time"`
}

// Match the issuer's scalar single audience without changing the global
// jwt.MarshalSingleStringAsArray option for other Laravel packages.
func (c claims) MarshalJSON() ([]byte, error) {
	type wire claims
	if len(c.Audience) != 1 {
		return json.Marshal(wire(c))
	}
	return json.Marshal(struct {
		wire
		Audience string `json:"aud"`
	}{wire(c), c.Audience[0]})
}

// Check the original number before jwt.NumericDate truncates fractional
// seconds or converts an out-of-range timestamp to an integer.
const lastNumericDate = 253402300799

type claimDate struct {
	value  *jwt.NumericDate
	expiry bool
}

// PHP accepts decimal numeric strings, including surrounding ASCII whitespace,
// a leading sign and omitted zeroes. ParseFloat alone also accepts hex, NaN,
// infinity and digit separators, which are not NumericDates.
func numericDateSeconds(raw []byte) (float64, bool) {
	number := string(raw)
	if len(raw) > 0 && raw[0] == '"' && json.Unmarshal(raw, &number) == nil {
		number = strings.Trim(number, " \t\n\r\f\v")
	}
	if strings.Trim(number, "0123456789+-.eE") != "" {
		return 0, false
	}
	seconds, err := strconv.ParseFloat(number, 64)
	return seconds, err == nil && seconds >= 0 && seconds <= lastNumericDate
}

func (d *claimDate) UnmarshalJSON(raw []byte) error {
	seconds, ok := numericDateSeconds(raw)
	if !ok {
		return errors.New("invalid JWT NumericDate")
	}
	// The PHP verifier compares integer clock ticks with exp, but explicitly
	// floors iat and nbf. Use the first invalid tick for both verification
	// and denylist expiry, including when a fractional token is logged out.
	if d.expiry {
		seconds = math.Ceil(seconds)
	}
	d.value = jwt.NewNumericDate(time.Unix(int64(seconds), 0))
	return nil
}

// Use the same scalar spelling for cache lookups as the PHP verifier.
// In particular, never route an integer identifier through float64.
type claimID string

func (id *claimID) UnmarshalJSON(raw []byte) error {
	switch raw[0] {
	case '"':
		return json.Unmarshal(raw, (*string)(id))
	case 'n', 'f':
		*id = ""
	case 't':
		*id = "1"
	case '[', '{':
		return errors.New("invalid JWT identifier")
	default:
		v := string(raw)
		if strings.ContainsAny(v, ".eE") {
			n, err := strconv.ParseFloat(v, 64)
			if err != nil {
				return err
			}
			// PHP uses 14 significant digits and includes a decimal
			// point on integral mantissas in scientific notation.
			v = strconv.FormatFloat(n, 'G', 14, 64)
			if mantissa, power, ok := strings.Cut(v, "E"); ok {
				if !strings.Contains(mantissa, ".") {
					mantissa += ".0"
				}
				v = mantissa + "E" + power[:1] + strings.TrimLeft(power[1:], "0")
			}
		} else if v == "-0" {
			v = "0"
		}
		*id = claimID(v)
	}
	return nil
}

type claimAudience []claimID

func (a *claimAudience) UnmarshalJSON(raw []byte) error {
	if raw[0] == '[' {
		return json.Unmarshal(raw, (*[]claimID)(a))
	}
	var id claimID
	if err := id.UnmarshalJSON(raw); err != nil {
		return err
	}
	*a = claimAudience{id}
	return nil
}

// A co-issuer may send auth_time as a fractional NumericDate or a numeric
// string. Missing or unusable times cannot establish recent authentication,
// even for a family created at the epoch. Other claims retain their types.
func (c *claims) UnmarshalJSON(data []byte) error {
	// JWT claim names are case-sensitive. Decoding the payload straight
	// into a Go struct would also match e.g. SUB or SCOPE.
	var raw map[string]json.RawMessage
	// Reject malformed Unicode before the v1 decoder can replace a lone
	// surrogate in an identifier or grant. PHP keeps the last duplicate.
	if err := jsonv2.Unmarshal(data, &raw, jsontext.AllowDuplicateNames(true)); err != nil {
		return err
	}
	*c = claims{AuthTime: -1}
	var family, id claimID
	var audience claimAudience
	var issued, before claimDate
	expires := claimDate{expiry: true}
	for name, dest := range map[string]any{
		"iss": &c.Issuer, "sub": &c.Subject, "jti": &id, "fid": &family,
		"aud": &audience, "iat": &issued, "nbf": &before, "exp": &expires,
	} {
		if v, ok := raw[name]; ok {
			if err := json.Unmarshal(v, dest); err != nil {
				return err
			}
		}
	}
	pin, scope, methods, authTime := raw["pin"], raw["scope"], raw["amr"], raw["auth_time"]
	c.hasPin = pin != nil && string(pin) != "null"
	c.hasScope = scope != nil && string(scope) != "null"
	for name := range raw {
		if reservedClaim(name) {
			delete(raw, name)
		}
	}
	if len(raw) != 0 {
		c.Extra = raw
	}
	// A non-string scope grants nothing. Only a literal true establishes
	// a pin. Authentication methods must be strings inside a JSON list.
	c.Pinned = string(pin) == "true"
	c.ID, c.Family = string(id), string(family)
	for _, id := range audience {
		if id != "" {
			c.Audience = append(c.Audience, string(id))
		}
	}
	c.IssuedAt, c.NotBefore, c.ExpiresAt = issued.value, before.value, expires.value
	if seconds, ok := numericDateSeconds(authTime); ok {
		c.AuthTime = int64(seconds)
	}
	return c.decodeGrants(scope, methods)
}

func (c *claims) decodeGrants(scope, methods json.RawMessage) error {
	if len(scope) > 0 && scope[0] == '"' {
		if err := json.Unmarshal(scope, &c.Scope); err != nil {
			return err
		}
	}
	if len(methods) > 0 && methods[0] == '[' {
		var entries []json.RawMessage
		if err := json.Unmarshal(methods, &entries); err != nil {
			return err
		}
		for _, raw := range entries {
			var method string
			if raw[0] == '"' && json.Unmarshal(raw, &method) == nil {
				c.AMR = append(c.AMR, method)
			}
		}
	}
	return nil
}

func (s *Server) sign(ctx context.Context, a *account, f *family, now int64, m *mintData) (string, error) {
	grants := a.scope
	if !s.cfg.Abilities {
		// PHP preserves an application's scope only when it owns the whole
		// grant. Even a pinned-empty or derived-empty grant takes priority.
		grants = ""
		if f.Scope == nil && m.derived == nil && m.legacyScope != nil {
			value, ok := m.legacyScope.(string)
			if !ok {
				return "", errors.New("scope claim must be a string")
			}
			grants = value
		}
	}
	if m.derived != nil {
		grants = *m.derived
	}
	if f.Scope != nil {
		grants = *f.Scope
	}
	grant, err := scope(strings.Split(grants, " "))
	if err != nil {
		return "", err
	}
	auth := sessionAuthentication(f.AuthenticationJSON, f.AMR, f.Created)
	at := jwt.NewNumericDate(time.Unix(now, 0))
	c := claims{RegisteredClaims: jwt.RegisteredClaims{
		Issuer: s.cfg.Issuer, Audience: s.audiences(), Subject: a.subject,
		ID: str.UUID(), IssuedAt: at, NotBefore: at, ExpiresAt: jwt.NewNumericDate(time.Unix(now+s.cfg.AccessTTL, 0)),
	}, Family: f.ID, Scope: grant, Pinned: f.Scope != nil, AMR: auth.Methods, AuthTime: -1}
	if auth.AuthTime != nil {
		c.AuthTime = *auth.AuthTime
	}
	var payload jwt.Claims = c
	if len(m.extra) != 0 || auth.AuthTime == nil {
		// MapClaims getters require []string audiences and JSON numbers.
		// Whole Unix seconds in the supported date range fit exactly in float64.
		fields := jwt.MapClaims{
			"iss": c.Issuer, "aud": []string(c.Audience), "sub": c.Subject, "jti": c.ID,
			"iat": float64(c.IssuedAt.Unix()), "nbf": float64(c.NotBefore.Unix()), "exp": float64(c.ExpiresAt.Unix()),
			"fid": c.Family,
		}
		if auth.AuthTime != nil {
			fields["auth_time"] = c.AuthTime
		}
		if len(c.Audience) == 1 {
			fields["aud"] = c.Audience[0]
		}
		if c.Pinned {
			fields["pin"] = true
		}
		if c.Scope != "" {
			fields["scope"] = c.Scope
		}
		if len(c.AMR) != 0 {
			fields["amr"] = c.AMR
		}
		for k, v := range m.extra {
			fields[k] = v
		}
		payload = fields
	}
	t := jwt.NewWithClaims(s.method, payload)
	t.Header["typ"] = "at+jwt"
	if _, symmetric := s.method.(*jwt.SigningMethodHMAC); !symmetric {
		t.Header["kid"] = s.cfg.KeyID
	}
	return s.signToken(ctx, m.TokenContext, t)
}

func (c *claims) hasLocalClaims() bool {
	return c.Family != "" && c.ID != "" && c.NotBefore != nil && c.IssuedAt != nil
}

// Check the complete set of claims expected from the local issuer.
func (s *Server) verify(raw string) *claims {
	c := s.parse(raw)
	if c == nil || !c.hasLocalClaims() {
		return nil
	}
	return c
}

func (s *Server) parse(raw string) *claims {
	if !validTokenLength(raw) {
		return nil
	}
	// jwt/v5 decodes headers with encoding/json v1, which replaces malformed
	// Unicode. Validate the original bytes before relying on typ or kid.
	encoded, _, _ := strings.Cut(raw, ".")
	header, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || !jsontext.Value(header).IsValid(jsontext.AllowDuplicateNames(true)) {
		return nil
	}
	var c claims
	t, err := jwt.ParseWithClaims(raw, &c, s.verificationKey, jwt.WithValidMethods([]string{s.method.Alg()}), jwt.WithIssuer(s.cfg.Issuer), jwt.WithAudience(s.audiences()...), jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithTimeFunc(s.now), jwt.WithLeeway(s.Leeway()), jwt.WithStrictDecoding())
	if err != nil {
		return nil
	}
	if !t.Valid || c.Subject == "" {
		return nil
	}
	return &c
}

func (s *Server) verificationKey(t *jwt.Token) (any, error) {
	kid, isString := t.Header["kid"].(string)
	if t.Header["kid"] != nil && !isString {
		return nil, errors.New("invalid key ID")
	}
	// A symmetric verifier has exactly one pinned key. PHP treats
	// a string kid as advisory only when there is no key set.
	if _, symmetric := s.method.(*jwt.SigningMethodHMAC); symmetric {
		kid = ""
	}
	typ, _ := t.Header["typ"].(string)
	typ = strings.ToLower(typ)
	key, ok := s.keys[kid]
	if !ok || t.Method != s.method || (typ != "at+jwt" && typ != "application/at+jwt") || t.Header["crit"] != nil {
		return nil, errors.New("invalid access token header")
	}
	return key, nil
}

// JWKS serves public verification keys in stable key ID order.
func (s *Server) JWKS(_ *web.Request) *web.Response {
	keys := publicKeySet(s.method.Alg(), s.keys)
	return web.JSON(object{"keys": keys}).WithHeader("Content-Type", "application/jwk-set+json").WithHeader("Cache-Control", "max-age=3600, public")
}

// Publish only keys that can verify the configured algorithm. The
// underlying public key pointers may be owned by the host.
func publicKeySet(algorithm string, public map[string]any) []object {
	keys := []object{}
	encode := base64.RawURLEncoding.EncodeToString
	for _, kid := range slices.Sorted(maps.Keys(public)) {
		key := public[kid]
		if _, err := publicMethod(key, algorithm); err != nil {
			continue
		}
		item := object{"alg": algorithm, "use": "sig", "kid": kid}
		switch pub := key.(type) {
		case *mldsa.PublicKey:
			item["kty"] = "AKP"
			item["pub"] = encode(pub.Bytes())
		case *rsa.PublicKey:
			item["kty"] = "RSA"
			item["n"] = encode(pub.N.Bytes())
			item["e"] = encode(big.NewInt(int64(pub.E)).Bytes())
		case *ecdsa.PublicKey:
			item["kty"] = "EC"
			item["crv"] = pub.Curve.Params().Name
			size := (pub.Curve.Params().BitSize + 7) / 8
			item["x"] = encode(pub.X.FillBytes(make([]byte, size)))
			item["y"] = encode(pub.Y.FillBytes(make([]byte, size)))
		}
		keys = append(keys, item)
	}
	return keys
}

func (s *Server) audiences() []string {
	return strings.Split(s.cfg.Audience, ",")
}

// VerifiedClaims returns an independent snapshot of the claims authenticated
// for this request. A principal created without a bearer token returns nil.
func (p Principal) VerifiedClaims() *AccessClaims {
	return p.verifiedClaims.snapshot()
}

func (original *claims) snapshot() *claims {
	if original == nil {
		return nil
	}
	c := *original
	c.Audience = slices.Clone(c.Audience)
	c.AMR = slices.Clone(c.AMR)
	if c.IssuedAt != nil {
		c.IssuedAt = new(*c.IssuedAt)
	}
	if c.NotBefore != nil {
		c.NotBefore = new(*c.NotBefore)
	}
	if c.ExpiresAt != nil {
		c.ExpiresAt = new(*c.ExpiresAt)
	}
	if c.Extra != nil {
		c.Extra = make(map[string]json.RawMessage, len(c.Extra))
		for name, value := range original.Extra {
			c.Extra[name] = slices.Clone(value)
		}
	}
	return &c
}

func validTokenLength(raw string) bool { return raw != "" && len(raw) <= 16384 }
