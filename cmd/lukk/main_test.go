package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stsepelin/lukk-go"
)

func TestCLIConfig(t *testing.T) {
	t.Setenv("LUKK_ALGORITHM", "HS256")
	t.Setenv("LUKK_GRACE", "0")
	t.Setenv("LUKK_CONFIRM_MFA_MAX_AGE", "0")
	t.Setenv("LUKK_FEAT_REGISTRATION", "true")
	t.Setenv("LUKK_LOCAL_SESSIONS_ONLY", "true")
	t.Setenv("LUKK_LOWERCASE_IDENTIFIERS", "true")
	t.Setenv("LUKK_FEAT_LOGOUT_ALL", "false")
	t.Setenv("LUKK_PASSKEY_ORIGINS", "https://one.test, https://two.test")
	cfg, err := configuration()
	if err != nil || !cfg.NoGrace || !cfg.ZeroMFAMaxAge || !cfg.Registration || !cfg.LocalSessionsOnly || !cfg.LowercaseIdentifiers || !cfg.DisableLogoutAll || len(cfg.Origins) != 2 {
		t.Fatal("settings not loaded", err)
	}
	for _, key := range []string{"LUKK_SUBJECT_TYPE", "LUKK_ALGORITHM", "LUKK_GRACE", "LUKK_FEAT_REGISTRATION", "LUKK_FEAT_LOGOUT_ALL", "LUKK_LOCAL_SESSIONS_ONLY", "LUKK_LOWERCASE_IDENTIFIERS", "LUKK_2FA_RECOVERY_CODES", "LUKK_ENCRYPTION_KEY"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, "invalid!")
			if _, err := configuration(); err == nil {
				t.Fatal("accepted invalid setting")
			}
		})
	}
	for kind, size := range map[string]int{"uuid": 36, "ulid": 26} {
		t.Run(kind, func(t *testing.T) {
			t.Setenv("LUKK_SUBJECT_TYPE", kind)
			settings, err := configuration()
			users, ok := settings.Users.(lukk.SubjectUsers)
			if err != nil || !ok || len(users.Generate()) != size {
				t.Fatal("invalid subject generator", err)
			}
		})
	}
	for _, algo := range []string{"RS256", "ES256"} {
		pem, err := lukk.GenerateKeys(algo, "example")
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "key.pem")
		if err = os.WriteFile(path, []byte(pem), 0600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("LUKK_ALGORITHM", algo)
		t.Setenv("LUKK_PRIVATE_KEY", path)
		if cfg, err = configuration(); err != nil || cfg.SigningKey == nil {
			t.Fatal(err)
		}
	}
}
func TestRateSettings(t *testing.T) {
	t.Setenv("LUKK_ALGORITHM", "HS256")
	t.Setenv("LUKK_LOGIN_DECAY", "13")
	t.Setenv("LUKK_LOGIN_IP_MAX_ATTEMPTS", "24")
	t.Setenv("LUKK_LOGIN_ACCOUNT_MAX_ATTEMPTS", "10")
	t.Setenv("LUKK_2FA_MAX_ATTEMPTS", "4")
	t.Setenv("LUKK_CONFIRM_DECAY", "20")
	c, err := configuration()
	if err != nil || c.Limits["ip"].Attempts != 24 || c.Limits["account"].Attempts != 10 || c.Limits["account"].DecaySeconds != 13 || c.Limits["two_factor"].Attempts != 4 || c.Limits["confirm"].DecaySeconds != 20 {
		t.Fatal("incorrect rate settings", err)
	}
	for _, key := range []string{"LUKK_REGISTER_MAX_ATTEMPTS", "LUKK_REFRESH_DECAY"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, "-1")
			if _, err := configuration(); err == nil {
				t.Fatal("accepted negative limit")
			}
		})
	}
}

func TestExplicitTwoFactorSetting(t *testing.T) {
	t.Setenv("LUKK_ALGORITHM", "HS256")
	for _, value := range []string{"", "false", "0", "true", "1", "invalid"} {
		t.Run("value="+value, func(t *testing.T) {
			t.Setenv("LUKK_FEAT_2FA", value)
			c, err := configuration()
			if value == "invalid" {
				if err == nil {
					t.Fatal("invalid 2FA setting accepted")
				}
				return
			}
			if err != nil || c.TwoFactor != (value == "true" || value == "1") || c.DisableTwoFactor != (value == "false" || value == "0") {
				t.Fatal("wrong 2FA setting", err)
			}
		})
	}
}

func TestCookieSecureSetting(t *testing.T) {
	t.Setenv("LUKK_ALGORITHM", "HS256")
	for _, raw := range []string{"true", "1", "false", "0", ""} {
		t.Setenv("LUKK_COOKIE_SECURE", raw)
		c, err := configuration()
		if err != nil || c.CookieSecure == nil || *c.CookieSecure != (raw == "true" || raw == "1") {
			t.Fatal("cookie setting", raw, err)
		}
	}
	t.Setenv("LUKK_COOKIE_SECURE", "invalid")
	if _, err := configuration(); err == nil {
		t.Fatal("invalid cookie security setting")
	}
}

func TestPasskeyChallengeTTL(t *testing.T) {
	t.Setenv("LUKK_ALGORITHM", "HS256")
	for raw, want := range map[string]int64{" 90 ": 90, "0": 0, "": 0, "-5": -5, "five minutes": 0} {
		t.Setenv("LUKK_PASSKEY_CHALLENGE_TTL", raw)
		c, err := configuration()
		if err != nil || c.PasskeyTTL != want || c.ZeroPasskeyTTL != (want == 0) {
			t.Errorf("%q: ttl=%d explicit zero=%v err=%v", raw, c.PasskeyTTL, c.ZeroPasskeyTTL, err)
		}
	}
}

func TestExplicitZeroFactorSettings(t *testing.T) {
	t.Setenv("LUKK_ALGORITHM", "HS256")
	t.Setenv("LUKK_2FA_WINDOW", "0")
	t.Setenv("LUKK_2FA_RECOVERY_CODES", "0")
	c, err := configuration()
	if err != nil || !c.ExactOTP || c.RecoveryCodes != 1 {
		t.Fatal("explicit zero should allow only the current step and one code", err)
	}
}

func TestLoginAndApplicationSettings(t *testing.T) {
	t.Setenv("LUKK_ALGORITHM", "HS256")
	t.Setenv("APP_NAME", "My app")
	t.Setenv("LUKK_COOKIE_REFRESH_NAME", "session")
	t.Setenv("LUKK_2FA_ISSUER", "")
	t.Setenv("LUKK_PASSKEY_RP_NAME", "")
	t.Setenv("LUKK_REHASH_ON_LOGIN", "false")
	t.Setenv("BCRYPT_ROUNDS", "10")
	c, err := configuration()
	if err != nil || c.CookieName != "session" || c.OTPIssuer != "My app" || c.RPName != "My app" || c.RehashOnLogin == nil || *c.RehashOnLogin || c.PasswordCost != 10 {
		t.Fatal("incorrect app settings", err)
	}
	t.Setenv("LUKK_2FA_ISSUER", "OTP")
	t.Setenv("LUKK_PASSKEY_RP_NAME", "RP")
	t.Setenv("LUKK_REHASH_ON_LOGIN", "true")
	c, err = configuration()
	if err != nil || c.OTPIssuer != "OTP" || c.RPName != "RP" || c.RehashOnLogin == nil || !*c.RehashOnLogin {
		t.Fatal("incorrect overrides", err)
	}
	for _, key := range []string{"LUKK_REHASH_ON_LOGIN", "BCRYPT_ROUNDS"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, "invalid")
			if _, err := configuration(); err == nil {
				t.Fatal("accepted invalid setting")
			}
		})
	}
}

func TestExplicitZeroLimits(t *testing.T) {
	t.Setenv("LUKK_ALGORITHM", "HS256")
	t.Setenv("LUKK_RATE_LIMIT_IPV6_PREFIX", "0")
	t.Setenv("LUKK_LEEWAY", "00")
	t.Setenv("LUKK_FORK_THRESHOLD", "0")
	cfg, err := configuration()
	if err != nil || cfg.IPv6Prefix != 32 || !cfg.NoLeeway || cfg.ForkThreshold != 2 {
		t.Fatal("explicit zero treated as missing", err)
	}
}

func TestConfiguredAccessLifetime(t *testing.T) {
	t.Setenv("LUKK_ALGORITHM", "HS256")
	for input, want := range map[string]int64{"": 900, "abc": 900, "NaN": 900, "+Inf": 900, "0x1p8": 900, "1_000": 900, "300": 300, " 300.5 ": 300, "3e2": 300, "-10": -10} {
		t.Setenv("LUKK_ACCESS_TTL", input)
		cfg, err := configuration()
		if err != nil || cfg.AccessTTL != want {
			t.Errorf("%q lifetime=%d, want %d, err=%v", input, cfg.AccessTTL, want, err)
		}
	}
}

func TestConfiguredForkThreshold(t *testing.T) {
	t.Setenv("LUKK_ALGORITHM", "HS256")
	for input, want := range map[string]int{"": 3, "unknown": 3, "0": 2, "1": 2, "2": 2, "5": 5, "5.5": 5} {
		t.Setenv("LUKK_FORK_THRESHOLD", input)
		cfg, err := configuration()
		if err != nil || cfg.ForkThreshold != want {
			t.Errorf("%q threshold=%d, want %d, err=%v", input, cfg.ForkThreshold, want, err)
		}
	}
}

func TestConfiguredClaimWindow(t *testing.T) {
	t.Setenv("LUKK_ALGORITHM", "HS256")
	for _, tc := range []struct {
		name, window, leeway string
		claim, skew          int64
		zero                 bool
	}{
		{"fractional", "1000.5", "5.5", 1000, 5, false},
		{"subsecond", "0.5", "0.5", 0, 0, true},
		{"disabled", "-5", "0", 0, 0, true},
		{"fallback", "soon", "abc", 0, 5, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LUKK_CLAIM_SECONDS", tc.window)
			t.Setenv("LUKK_LEEWAY", tc.leeway)
			c, err := configuration()
			if err != nil || c.ClaimSeconds != tc.claim || c.Leeway != tc.skew || c.NoLeeway != tc.zero {
				t.Fatal("incorrect claim or leeway setting", err)
			}
		})
	}
}

func TestLockoutAndWindowSettings(t *testing.T) {
	for _, tc := range []struct {
		name, flag, attempts, release, window string
		cap, seconds, steps                   int
		exact                                 bool
	}{
		{"missing cap", "true", "", "", "1", 100, 0, 1, false},
		{"numeric", "true", "3", "30", "2", 3, 30, 1, false},
		{"legacy opt in", "", "3", "30", "1", 3, 30, 1, false},
		{"legacy disabled", "", "0", "0", "0", 0, 0, 0, true},
		{"legacy padded zero", "", "00", "0", "0", 0, 0, 0, true},
		{"explicit off", "false", "3", "0", "0", 0, 0, 0, true},
		{"explicit zero", "true", "0", "-5", "0", 1, 0, 0, true},
		{"ceiling", "true", "150", "10", "25", 100, 10, 1, false},
		{"typo", "true", "abc", "abc", "abc", 100, 0, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LUKK_FEAT_LOCKOUT", tc.flag)
			t.Setenv("LUKK_LOCKOUT_MAX_ATTEMPTS", tc.attempts)
			t.Setenv("LUKK_LOCKOUT_RELEASE_AFTER", tc.release)
			t.Setenv("LUKK_2FA_WINDOW", tc.window)
			c, err := configuration()
			if err != nil || c.LockoutAttempts != tc.cap || c.ReleaseAfter != int64(tc.seconds) || c.OTPWindow != tc.steps || c.ExactOTP != tc.exact {
				t.Errorf("cap %d release %d window %d exact %t: %v", c.LockoutAttempts, c.ReleaseAfter, c.OTPWindow, c.ExactOTP, err)
			}
		})
	}
	t.Setenv("LUKK_FEAT_LOCKOUT", "")
	for _, cap := range []string{"-1", "abc"} {
		t.Setenv("LUKK_LOCKOUT_MAX_ATTEMPTS", cap)
		if _, err := configuration(); err == nil {
			t.Fatal("accepted invalid legacy lockout cap", cap)
		}
	}
	t.Setenv("LUKK_FEAT_LOCKOUT", "maybe")
	if _, err := configuration(); err == nil {
		t.Fatal("accepted invalid lockout switch")
	}
}

func TestCLIWindowBounds(t *testing.T) {
	t.Setenv("LUKK_ALGORITHM", "HS256")
	t.Setenv("LUKK_RATE_LIMIT_IPV6_PREFIX", "56")
	t.Setenv("LUKK_2FA_RECOVERY_CODES", "12")
	t.Setenv("LUKK_CONFIRM_MFA_MAX_AGE", "60")
	t.Setenv("LUKK_LOGIN_TIMEBOX_MICROS", "9223372036854775")
	c, err := configuration()
	if err != nil || c.IPv6Prefix != 56 || c.RecoveryCodes != 12 || c.ZeroMFAMaxAge || c.LoginTimebox != 9223372036854775000 {
		t.Fatal(c.IPv6Prefix, c.RecoveryCodes, c.ZeroMFAMaxAge, c.LoginTimebox, err)
	}
	t.Setenv("LUKK_LOGIN_TIMEBOX_MICROS", "9223372036854776")
	if _, err := configuration(); err == nil {
		t.Fatal("overflowing login timebox accepted")
	}
}
