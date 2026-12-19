package lukk

import (
	"database/sql"
	"encoding/json"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestAccessTokenRequirements(t *testing.T) {
	t.Parallel()
	key := []byte(secret())
	s, err := New(&sql.DB{}, Config{SigningKey: key, Issuer: "test", Audience: "api", PasswordCost: 4})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	for _, tc := range []struct {
		name  string
		alter func(*jwt.Token, jwt.MapClaims)
		valid bool
	}{
		{"valid", func(*jwt.Token, jwt.MapClaims) {}, true},
		{"wrong purpose", func(t *jwt.Token, _ jwt.MapClaims) { t.Header["typ"] = "JWT" }, false},
		{"wrong algorithm", func(t *jwt.Token, _ jwt.MapClaims) { t.Method = jwt.SigningMethodHS512 }, false},
		{"foreign issuer", func(_ *jwt.Token, c jwt.MapClaims) { c["iss"] = "different" }, false},
		{"wrong audience", func(_ *jwt.Token, c jwt.MapClaims) { c["aud"] = "admin" }, false},
		{"no expiry", func(_ *jwt.Token, c jwt.MapClaims) { delete(c, "exp") }, false},
		{"not yet valid", func(_ *jwt.Token, c jwt.MapClaims) { c["nbf"] = now + 30 }, false},
		{"no family", func(_ *jwt.Token, c jwt.MapClaims) { delete(c, "fid") }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := jwt.MapClaims{"sub": "1", "fid": "family", "jti": "id", "iss": "test", "aud": "api", "iat": now, "nbf": now, "exp": now + 60}
			token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
			token.Header["typ"] = "at+jwt"
			tc.alter(token, claims)
			raw, err := token.SignedString(key)
			if err != nil {
				t.Fatal(err)
			}
			if (s.verify(raw) != nil) != tc.valid {
				t.Fatal("unexpected access decision")
			}
		})
	}
}

func TestSignInTimeForPasswordStepUp(t *testing.T) {
	key := []byte(secret())
	s, err := New(&sql.DB{}, Config{SigningKey: key, Issuer: "test", Audience: "api", PasswordCost: 4, MFAMaxAge: 60})
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return time.Unix(100, 0) }
	for _, tc := range []struct {
		value   any
		created int64
		recent  bool
	}{
		{40.1, 40, true}, {"40", 40, true}, {39.99, 39, false},
		{105.99, 105, true}, {"106", 106, false}, {100, 50, false},
		{nil, 0, false}, {"invalid", 100, false}, {true, 100, false}, {1e80, 100, false}, {-1, -1, false},
	} {
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
			"sub": "1", "fid": "family", "jti": "id", "iss": "test", "aud": "api", "iat": 100, "nbf": 100, "exp": 160,
			"amr": []string{"pwd", "otp", "mfa"}, "auth_time": tc.value,
		})
		token.Header["typ"] = "at+jwt"
		raw, err := token.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		q := request{Server: s, now: 100, claims: s.verify(raw), f: &family{Created: tc.created}}
		if q.claims == nil || q.recentMFA() != tc.recent {
			t.Errorf("unexpected MFA decision for %v, family created at %d", tc.value, tc.created)
		}
	}
}

func TestNumericDateRange(t *testing.T) {
	key := []byte(secret())
	s, err := configure(Config{SigningKey: key, Issuer: "test", Audience: "api", PasswordCost: 4})
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return time.Unix(100, 0) }
	for _, tc := range []struct {
		field string
		value any
		valid bool
	}{
		{"exp", 1e30, false}, {"iat", 1e30, false}, {"nbf", -1e30, false},
		{"exp", "1000", true}, {"exp", "1e30", false},
		{"exp", 1000.5, true}, {"iat", 99.5, true},
		{"iat", 0, true}, {"iat", -1, false}, {"iat", -0.5, false},
		{"exp", 253402300799, true}, {"exp", 253402300800, false},
		{"exp", 253402300799.5, false}, {"iat", nil, false}, {"nbf", nil, false},
	} {
		c := jwt.MapClaims{"sub": "1", "iss": "test", "aud": "api", "iat": 100, "nbf": 100, "exp": 1000}
		c[tc.field] = tc.value
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, c)
		token.Header["typ"] = "at+jwt"
		raw, err := token.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		if (s.parse(raw) != nil) != tc.valid {
			t.Errorf("unexpected decision for %s = %v", tc.field, tc.value)
		}
	}
}

func TestCoIssuerIdentifiers(t *testing.T) {
	s, err := configure(Config{SigningKey: []byte(secret()), Issuer: "test", Audience: "7", PasswordCost: 4})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name          string
		aud, jti, fid any
		valid         bool
	}{
		{"integers", 7, int64(9007199254740993), 4242, true},
		{"list", []any{"other", 7}, "9007199254740993", "4242", true},
		{"nested audience", []any{7, []string{"7"}}, 1, 2, false},
		{"object audience", map[string]int{"x": 7}, 1, 2, false},
		{"object family", 7, 1, map[string]int{"x": 42}, false},
		{"array id", 7, []int{1}, 42, false},
		{"array family", 7, 42, []int{1}, false},
		{"object id", 7, map[string]int{"x": 1}, 42, false},
		{"different audience", 8, 1, 42, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": "1", "iss": "test", "aud": tc.aud, "exp": s.now().Unix() + 120, "jti": tc.jti, "fid": tc.fid})
			token.Header["typ"] = "at+jwt"
			raw, err := token.SignedString(s.cfg.SigningKey)
			if err != nil {
				t.Fatal(err)
			}
			c := s.parse(raw)
			if (c != nil) != tc.valid || c != nil && (c.ID != "9007199254740993" || c.Family != "4242") {
				t.Fatal("wrong verification result or loss of identifier precision")
			}
		})
	}
}

func TestCoIssuerScalarSpelling(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, wire, want string }{
		{"fraction", "42.8", "42.8"}, {"exponent", "1e30", "1.0E+30"},
		{"negative exponent", "1e-5", "1.0E-5"}, {"boolean", "true", "1"},
		{"false", "false", ""}, {"null", "null", ""}, {"integer", "9223372036854775808", "9223372036854775808"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var c AccessClaims
			if err := json.Unmarshal([]byte(`{"jti":`+tc.wire+`}`), &c); err != nil || c.ID != tc.want {
				t.Fatal(c.ID, err)
			}
		})
	}
}
