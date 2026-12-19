package lukk

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestInvalidConfig(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"conflicting logout":       func(c *Config) { c.DisableLogoutAll, c.EnableLogoutAll = true, true },
		"conflicting auth gates":   func(c *Config) { c.DisableAuthGates, c.EnableAuthGates = true, true },
		"conflicting abilities":    func(c *Config) { c.DisableAbilities, c.Abilities = true, true },
		"conflicting verification": func(c *Config) { c.BlockUnverified, c.AllowUnverified = true, true },
		"conflicting lockout":      func(c *Config) { c.DisableLockout, c.LockoutAttempts = true, 3 },
		"conflicting claim":        func(c *Config) { c.NoClaimDeadline, c.ClaimSeconds = true, 30 },
		"conflicting release":      func(c *Config) { c.NoLockoutRelease, c.ReleaseAfter = true, 30 },
		"conflicting grace":        func(c *Config) { c.NoGrace, c.Grace = true, 30 },
		"conflicting leeway":       func(c *Config) { c.NoLeeway, c.Leeway = true, 3 },
		"conflicting OTP":          func(c *Config) { c.ExactOTP, c.OTPWindow = true, 2 },
		"conflicting timebox":      func(c *Config) { c.NoLoginTimebox, c.LoginTimebox = true, 1 },
		"two login hooks": func(c *Config) {
			c.Hooks.AuthenticateCredentials = func(context.Context, LoginCredentials) (int64, error) { return 0, nil }
			c.Hooks.AuthenticateUsing = func(context.Context, string, string) (int64, error) { return 0, nil }
		},
		"two registration validators": func(c *Config) {
			c.Hooks.RegistrationRules = func(context.Context, RegistrationInput) (map[string]any, error) { return nil, nil }
			c.Hooks.RegisterValidation = func(context.Context, map[string]any) map[string]string { return nil }
		},
		"conflicting 2FA":           func(c *Config) { c.TwoFactor, c.DisableTwoFactor = true, true },
		"missing issuer":            func(c *Config) { c.Issuer = "" },
		"empty audience entry":      func(c *Config) { c.Audience = ", ,0" },
		"nested identifier":         func(c *Config) { c.Identifier = "user.name" },
		"password identifier":       func(c *Config) { c.Identifier = "myPassWordHash" },
		"numeric identifier":        func(c *Config) { c.Identifier = "123" },
		"identifier punctuation":    func(c *Config) { c.Identifier = "id;delete" },
		"integer guard":             func(c *Config) { c.Guard = "0" },
		"unsafe guard":              func(c *Config) { c.Guard = "admin.*" },
		"route wildcard":            func(c *Config) { c.Path = "auth/{id}" },
		"invalid cookie":            func(c *Config) { c.CookieName = "refresh;other" },
		"negative ttl":              func(c *Config) { c.AccessTTL = -1 },
		"negative decay":            func(c *Config) { c.Limits = map[string]RateLimit{"login": {DecaySeconds: -1}} },
		"invalid cost":              func(c *Config) { c.PasswordCost = 17 },
		"negative confirmation ttl": func(c *Config) { c.ConfirmationTTL = -1 },
		"negative timebox":          func(c *Config) { c.LoginTimebox = -time.Second },
		"missing encryption key":    func(c *Config) { c.TwoFactor = true },
		"shared keys":               func(c *Config) { c.SigningKey = c.EncryptionKey; c.TwoFactor = true },
		"short HMAC":                func(c *Config) { c.SigningKey = []byte("weak") },
		"invalid RSA":               func(c *Config) { c.SigningKey = &rsa.PrivateKey{} },
		"invalid EC":                func(c *Config) { c.SigningKey = &ecdsa.PrivateKey{} },
		"missing signing key":       func(c *Config) { c.SigningKey = nil },
		"bad passkey verification":  func(c *Config) { c.UserVerification = "sometimes" },
		"missing passkey origin":    func(c *Config) { c.RPID = "test.example" },
		"verification disabled":     func(c *Config) { c.BlockUnverified = true },
		"missing mail":              func(c *Config) { c.PasswordReset = true },
		"invalid URL": func(c *Config) {
			c.PasswordReset = true
			c.Notify = func(context.Context, string, string, string) error { return nil }
			c.ResetURL = "http://example.test/"
		},
		"missing URL signature": func(c *Config) {
			c.EmailVerification = true
			c.AuthURL = "https://test.example/auth"
			c.Notify = func(context.Context, string, string, string) error { return nil }
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := Config{Issuer: "test", Audience: "api", SigningKey: []byte(secret()), PasswordCost: 4}
			if name == "shared keys" {
				c.EncryptionKey = []byte(secret()[:32])
			}
			change(&c)
			if _, err := New(&sql.DB{}, c); err == nil {
				t.Fatal("configuration should have failed")
			}
		})
	}
	if _, err := New(nil, Config{}); err == nil {
		t.Fatal("nil pool")
	}
	if _, err := NewWithDatabase(nil, Config{}); err == nil {
		t.Fatal("nil database")
	}
}

func TestKeyRotation(t *testing.T) {
	old, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	current, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Issuer: "test", Audience: "api", SigningKey: current, PasswordCost: 4, KeyID: "current", Previous: map[string]any{"old": &old.PublicKey}}
	s, err := New(&sql.DB{}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"sub": "1", "fid": "family", "jti": "id", "iss": "test", "aud": "api", "iat": now, "nbf": now, "exp": now + 60})
	token.Header["typ"] = "Application/AT+JWT"
	for _, test := range []struct {
		kid any
		ok  bool
	}{{"old", true}, {"current", false}, {"unknown", false}, {nil, false}, {[]any{}, false}} {
		token.Header["kid"] = test.kid
		raw, err := token.SignedString(old)
		if err != nil {
			t.Fatal(err)
		}
		if (s.verify(raw) != nil) != test.ok {
			t.Fatal("key selection failed")
		}
	}
	if s.verify(strings.Repeat("x", 16385)) != nil {
		t.Fatal("oversized token")
	}
	cfg.Previous = map[string]any{"current": &old.PublicKey}
	if _, err = New(&sql.DB{}, cfg); err == nil {
		t.Fatal("active key shadowed")
	}
	cfg.Previous = map[string]any{"old": old}
	if _, err = New(&sql.DB{}, cfg); err == nil {
		t.Fatal("private key in verification ring")
	}
}

func TestClaimWindowConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		claim, access, leeway int64
		noLeeway              bool
		want                  int64
	}{
		{"disabled", 0, 900, 0, false, 0},
		{"default lifetime", 1, 0, 0, false, 905},
		{"minimum", 10, 30, 0, true, 60},
		{"explicit tolerance", 10, 120, 21, false, 141},
		{"negative tolerance", 10, 100, -50, false, 100},
		{"capped tolerance", 10, 100, 86400, false, 400},
		{"no tolerance", 10, 120, 0, true, 120},
		{"longer window", 3600, 900, 0, false, 3600},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := configure(Config{SigningKey: []byte(secret()), Issuer: "test", Audience: "api", PasswordCost: 4, ClaimSeconds: tc.claim, AccessTTL: tc.access, Leeway: tc.leeway, NoLeeway: tc.noLeeway})
			if err != nil {
				t.Fatal(err)
			}
			if s.cfg.ClaimSeconds != tc.want {
				t.Fatalf("window = %d, want %d", s.cfg.ClaimSeconds, tc.want)
			}
		})
	}
}

func TestAlgorithmPinning(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, algorithm string
		signing         any
		previous        map[string]any
	}{
		{"short HS384", "HS384", make([]byte, 47), nil},
		{"short HS512", "HS512", make([]byte, 63), nil},
		{"wrong key type", "RS256", []byte(secret()), nil},
		{"wrong curve", "ES256", key, nil},
		{"mixed curves", "ES384", key, map[string]any{"old": &other.PublicKey}},
		{"unsupported", "none", []byte(secret()), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := configure(Config{Issuer: "test", Audience: "api", SigningKey: tc.signing, Algorithm: tc.algorithm, Previous: tc.previous, PasswordCost: 4}); err == nil {
				t.Fatal("accepted invalid signing configuration")
			}
		})
	}
	secretKey := []byte(secret() + secret())
	s, err := configure(Config{Issuer: "test", Audience: "api", SigningKey: secretKey, Algorithm: "HS512", PasswordCost: 4})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	for _, method := range []jwt.SigningMethod{jwt.SigningMethodHS512, jwt.SigningMethodHS256} {
		token := jwt.NewWithClaims(method, jwt.MapClaims{"sub": "1", "fid": "family", "jti": "id", "iss": "test", "aud": "api", "iat": now, "nbf": now, "exp": now + 60})
		token.Header["typ"] = "at+jwt"
		raw, err := token.SignedString(secretKey)
		if err != nil || (s.verify(raw) != nil) != (method == jwt.SigningMethodHS512) {
			t.Fatal("HMAC algorithm validation", method.Alg(), err)
		}
	}
}

func TestNotificationURLs(t *testing.T) {
	for _, link := range []string{"https://example.test?", "https://example.test?q=x", "https://example.test#key", "https://user@example.test", "https:///host", "http://example.test", "http://[::1]", "%zz", "https://example.test", "http://localhost:3000", "http://127.0.0.1:8000"} {
		t.Run(link, func(t *testing.T) {
			c := testConfig()
			c.EmailVerification = true
			c.AuthURL = link
			c.URLKey = secret()
			c.Notify = func(context.Context, string, string, string) error { return nil }
			want := link == "https://example.test" || link == "http://localhost:3000" || link == "http://127.0.0.1:8000"
			if _, err := configure(c); (err == nil) != want {
				t.Errorf("accepted=%v, want %v: %v", err == nil, want, err)
			}
		})
	}
}

func TestServerConfigEdges(t *testing.T) {
	pool, err := Open(t.TempDir() + "/test.sqlite")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if pool.Stats().MaxOpenConnections != 4 {
		t.Fatal("unbounded SQLite pool")
	}
	c := testConfig()
	c.AccessTTL, c.RefreshTTL, c.PasswordCost = 1, 1, maxPasswordCost
	c.PasswordReset = true
	if _, err := configure(c); err == nil || err.Error() != "notification handler required" {
		t.Fatal("valid upper cost and minimum lifetimes must reach the notification check", err)
	}
	for name, change := range map[string]func(*Config){
		"missing notification handler": func(c *Config) { c.EmailVerification = true; c.AuthURL = "https://example.test"; c.URLKey = secret() },
		"missing origins":              func(c *Config) { c.RPID = "example.test" },
		"missing RP":                   func(c *Config) { c.Origins = []string{"https://example.test"} },
		"nil RSA":                      func(c *Config) { c.SigningKey = (*rsa.PrivateKey)(nil) },
		"nil EC":                       func(c *Config) { c.SigningKey = (*ecdsa.PrivateKey)(nil) },
		"missing RSA modulus":          func(c *Config) { c.SigningKey = &rsa.PrivateKey{} },
		"missing EC scalar":            func(c *Config) { c.SigningKey = &ecdsa.PrivateKey{} },
	} {
		t.Run(name, func(t *testing.T) {
			c := testConfig()
			change(&c)
			if _, err := configure(c); err == nil {
				t.Fatal("invalid configuration accepted")
			} else if (name == "missing origins" || name == "missing RP") && err.Error() != "passkeys require RP ID and origins" {
				t.Fatal(err)
			}
		})
	}
}

func TestInheritedGuardRestrictions(t *testing.T) {
	for _, base := range []bool{false, true} {
		parent := Config{LowercaseIdentifiers: base, LocalSessionsOnly: base, DisableRoutes: base}
		child := Config{Guard: "admin", LowercaseIdentifiers: !base, LocalSessionsOnly: !base, DisableRoutes: !base}
		if err := child.inheritGuard(parent); err != nil || !child.LowercaseIdentifiers || !child.LocalSessionsOnly || !child.DisableRoutes {
			t.Fatalf("lost guard policy: %v", err)
		}
	}
}

func TestGuardWindowBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name string
		c    Config
		want time.Duration
	}{
		{"default", Config{}, time.Second},
		{"disabled", Config{NoResetTimebox: true}, 0},
		{"override", Config{ResetTimebox: time.Millisecond}, time.Millisecond},
		{"maximum lifetimes", Config{ResetThrottle: 315360000, PasskeyTTL: 315360000, ResetTTL: 315360000, ConfirmationTTL: 1}, time.Second},
		{"optional features", Config{Guard: "001", DisablePasskeys: true, Limits: map[string]RateLimit{"login": {}}}, time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.c
			c.Audience = "public"
			if err := c.defaults(); err != nil || c.ResetTimebox != tc.want {
				t.Fatal(c.ResetTimebox, err)
			}
		})
	}
}

func testConfig() Config {
	return Config{Issuer: "test", Audience: "public", SigningKey: []byte(secret()), PasswordCost: 4, Registration: true, LoginTimebox: time.Millisecond, ResetTimebox: time.Millisecond}
}

func TestPasskeyLifetimeOverrides(t *testing.T) {
	for _, c := range []Config{{PasskeyTTL: 315360001}, {PasskeyTTL: 1, ZeroPasskeyTTL: true}} {
		c.Audience = "api"
		if err := c.defaults(); err == nil || err.Error() != "invalid passkey challenge lifetime" {
			t.Fatal(err)
		}
	}
}
