//go:build integration

package lukk

import (
	"slices"
	"strings"
	"testing"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/auth"
)

// Unit/LukkHubConfigTest.php:29. Tooling can enumerate declarations before
// boot, even when a duplicate declaration will fail installation.
func TestDeclaredGuardNames(t *testing.T) {
	p := Package{}
	if !slices.Equal(p.GuardNames(), []string{"api"}) {
		t.Fatal("missing default guard")
	}
	p.Default.Guard = "web2"
	p.Guards = []Config{{Guard: "admin"}, {Guard: "web2"}, {Guard: "ops"}, {Guard: "admin"}}
	if names := p.GuardNames(); !slices.Equal(names, []string{"web2", "admin", "ops"}) {
		t.Fatal(names)
	}
}

// Unit/LukkHubConfigTest.php:64. An explicitly unbound domain overrides the
// default's restriction, while an omitted one inherits it.
func TestGuardWildcardOverride(t *testing.T) {
	base := testConfig()
	base.Domain = "member.example"
	for _, wildcard := range []bool{false, true} {
		c := Config{Guard: "admin", Audience: "staff", WildcardDomain: wildcard}
		if err := c.inheritGuard(base); err != nil || (c.Domain == "") != wildcard {
			t.Fatal("wrong inherited host", c.Domain, err)
		}
		f := setup(t, func(config *Config) { *config = c })
		f.call(t, 422, "POST", "https://member.example/auth/login", object{}, "", "")
		want := 404
		if wildcard {
			want = 422
		}
		f.call(t, want, "POST", "https://other.example/auth/login", object{}, "", "")
	}
	base.WildcardDomain = true
	if _, err := configure(base); err == nil {
		t.Fatal("conflicting domain settings accepted")
	}
}

// Unit/LukkHubConfigTest.php:274. Each guard has one typed user provider
// for both passwords and token subjects. Reject missing adapters at boot.
func TestGuardRejectsMissingUserProvider(t *testing.T) {
	for _, users := range []UserProvider{
		(*DatabaseUsers)(nil),
		LaravelUsers{},
		&LaravelUsers{Provider: (*auth.ModelUsers[models.User])(nil)},
		HostUsers[hostMember]{Namespace: "users", Provider: (*auth.ModelUsers[hostMember])(nil)},
	} {
		c := testConfig()
		c.Registration = false
		c.Users = users
		if _, err := configure(c); err == nil || !strings.Contains(err.Error(), "provider") {
			t.Errorf("accepted missing %T provider: %v", users, err)
		}
	}
}

// Feature/AbilitiesTest.php:444. An empty slice is also an explicit grant.
func TestAssumedAbilitiesRequireTestMode(t *testing.T) {
	for _, list := range []Abilities{{}, {"*"}} {
		if _, err := assumedScope(list, false); err == nil {
			t.Fatal("assumed grant accepted outside tests")
		}
		if _, err := assumedScope(list, true); err != nil {
			t.Fatal(err)
		}
	}
}

func TestConfiguredLockoutCeiling(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		input, cap int
	}{
		{"disabled", 0, 0}, {"one", 1, 1}, {"ceiling", 100, 100}, {"above", 150, 100},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testConfig()
			c.LockoutAttempts = tc.input
			s, err := configure(c)
			if err != nil {
				t.Fatal(err)
			}
			if s.cfg.LockoutAttempts != tc.cap {
				t.Errorf("attempt cap %d, want %d", s.cfg.LockoutAttempts, tc.cap)
			}
		})
	}
}

func TestMissingPackageConfig(t *testing.T) {
	p := Package{}
	if _, err := configure(p.Default); err == nil || !strings.Contains(err.Error(), "issuer and audience") {
		t.Fatal("missing guard configuration", err)
	}
	p.Default.Issuer, p.Default.Audience = "test", "api"
	if _, err := configure(p.Default); err == nil {
		t.Fatal("unconfigured signing key accepted")
	}
}

func TestRejectTypedNilAdapters(t *testing.T) {
	for name, apply := range map[string]func(*Config){
		"issuer":            func(c *Config) { c.TokenIssuer = (*JWTIssuer)(nil) },
		"verifier function": func(c *Config) { c.TokenVerifier = verifyFunc(nil) },
		"verifier":          func(c *Config) { c.TokenVerifier = (*Verifier)(nil) },
		"denylist":          func(c *Config) { c.Denylist = (*CacheDenylist)(nil) },
		"refresh":           func(c *Config) { c.RefreshTokens = (*DatabaseRefreshTokens)(nil) },
		"lockouts":          func(c *Config) { c.Lockouts = (*DatabaseLockouts)(nil) },
		"reset":             func(c *Config) { c.ResetTokens = (*DatabaseResetTokens)(nil) },
		"passkey":           func(c *Config) { c.Passkeys = (*DatabasePasskeys)(nil) },
		"OTP":               func(c *Config) { c.OTP = (*TOTPProvider)(nil) },
		"ceremony":          func(c *Config) { c.Ceremony = (*incompleteCeremony)(nil) },
		"password policy":   func(c *Config) { c.PasswordPolicy = (*unavailablePolicy)(nil) },
	} {
		c := testConfig()
		apply(&c)
		if _, err := configure(c); err == nil || !strings.Contains(err.Error(), "nil ") {
			t.Errorf("%s: expected nil adapter error, got %v", name, err)
		}
	}
}

func TestInheritedFactorProviders(t *testing.T) {
	parent := Config{TwoFactor: true, OTP: &TOTPProvider{}, RPID: "localhost", Origins: []string{"https://localhost"}, Ceremony: &incompleteCeremony{}}
	for name, child := range map[string]Config{
		"inherit":            {},
		"RP override":        {RPID: "elsewhere"},
		"origins override":   {Origins: []string{}},
		"explicit providers": {Ceremony: &incompleteCeremony{}, OTP: incompleteOTP{}},
	} {
		t.Run(name, func(t *testing.T) {
			child.Guard = "staff"
			explicit := child.Ceremony
			if err := child.inheritGuard(parent); err != nil {
				t.Fatal(err)
			}
			if !child.TwoFactor || child.OTP == nil || (child.OTP == parent.OTP) != (name != "explicit providers") {
				t.Fatal("incorrect OTP inheritance")
			}
			if name == "inherit" {
				explicit = parent.Ceremony
			}
			if child.Ceremony != explicit || child.Origins == nil || (len(child.Origins) == 0) != (name == "origins override") {
				t.Fatal("incorrect ceremony or origin inheritance")
			}
		})
	}
	for name, c := range map[string]Config{"origins": {Origins: parent.Origins}, "ceremony": {Ceremony: parent.Ceremony}, "RP": {RPID: parent.RPID}} {
		t.Run("disabled "+name, func(t *testing.T) {
			c.DisablePasskeys = true
			c.Issuer, c.Audience, c.SigningKey = "test", "api", []byte(secret())
			if _, err := configure(c); err == nil || err.Error() != "conflicting guard feature settings" {
				t.Fatal(err)
			}
		})
	}
}
