package lukk

import (
	"cmp"
	"errors"
	"maps"
	"slices"
)

// GuardNames lists the declared guards in order, starting with the default.
// It can be called before registration. A duplicate declaration is listed
// once here and still rejected when the package is installed.
func (p Package) GuardNames() []string {
	names := []string{defaultGuardName(p.Default.Guard)}
	for _, c := range p.Guards {
		if !slices.Contains(names, c.Guard) {
			names = append(names, c.Guard)
		}
	}
	return names
}

// Merge the declared policy before defaults and validation. In particular,
// never inherit a claim window already clamped to a different token lifetime.
// Application callbacks and custom signing/verifying services stay local.
func (c *Config) inheritGuard(base Config) error {
	if c.Guard == "" {
		return errors.New("additional guard requires a name")
	}
	c.Registration = false
	c.LowercaseIdentifiers = c.LowercaseIdentifiers || base.LowercaseIdentifiers
	c.LocalSessionsOnly = c.LocalSessionsOnly || base.LocalSessionsOnly
	c.Issuer = cmp.Or(c.Issuer, base.Issuer)
	c.Identifier = cmp.Or(c.Identifier, base.Identifier)
	c.Path = cmp.Or(c.Path, base.Path)
	if !c.WildcardDomain {
		c.Domain = cmp.Or(c.Domain, base.Domain)
	}
	c.Connection = cmp.Or(c.Connection, base.Connection)
	c.DisableRoutes = c.DisableRoutes || base.DisableRoutes
	// Secondary guards cannot issue reset links, but changing a shared
	// account password or deleting the account must invalidate its links.
	if c.Connection == base.Connection && c.ResetTokens == nil && c.ResetConnection == "" && c.ResetDatabase == nil {
		c.ResetTokens, c.ResetConnection, c.ResetDatabase = base.ResetTokens, base.ResetConnection, base.ResetDatabase
	}
	if c.Users == nil {
		c.Users = base.Users
	}
	// A guard with its own keys must never accept or publish the primary
	// guard's keys. Its audience is always required independently.
	if c.SigningKey == nil && c.KeyID == "" && c.Previous == nil {
		c.SigningKey, c.KeyID, c.Previous = base.SigningKey, base.KeyID, base.Previous
		c.Algorithm = cmp.Or(c.Algorithm, base.Algorithm)
	}
	if len(c.EncryptionKey) == 0 {
		c.EncryptionKey = base.EncryptionKey
	}
	if !c.BodyMode && !c.CookieMode {
		c.CookieMode = base.CookieMode
	}
	if c.CookieSecure == nil {
		c.CookieSecure = base.CookieSecure
	}
	c.CookieName = cmp.Or(c.CookieName, base.CookieName, "__Host-refresh") + "-" + c.Guard

	c.AccessTTL = cmp.Or(c.AccessTTL, base.AccessTTL)
	c.RefreshTTL = cmp.Or(c.RefreshTTL, base.RefreshTTL)
	c.ForkThreshold = cmp.Or(c.ForkThreshold, base.ForkThreshold)
	c.ConfirmationTTL = cmp.Or(c.ConfirmationTTL, base.ConfirmationTTL)
	c.ConfirmationHeader = cmp.Or(c.ConfirmationHeader, base.ConfirmationHeader)
	if c.PasswordDriver == "" && c.PasswordCost == 0 {
		c.PasswordDriver = base.PasswordDriver
	}
	if c.PasswordDriver == "argon2id" {
		c.Argon2id.Memory = cmp.Or(c.Argon2id.Memory, base.Argon2id.Memory)
		c.Argon2id.Time = cmp.Or(c.Argon2id.Time, base.Argon2id.Time)
		c.Argon2id.Threads = cmp.Or(c.Argon2id.Threads, base.Argon2id.Threads)
		c.MigrateBcrypt = c.MigrateBcrypt || base.MigrateBcrypt
	}
	c.PasswordCost = cmp.Or(c.PasswordCost, base.PasswordCost)
	if c.RehashOnLogin == nil {
		c.RehashOnLogin = base.RehashOnLogin
	}
	c.IPv6Prefix = cmp.Or(c.IPv6Prefix, base.IPv6Prefix)
	c.RateMultiplier = cmp.Or(c.RateMultiplier, base.RateMultiplier)
	c.Limits = mergeLimits(base.Limits, c.Limits)
	inheritWindow(&c.ClaimSeconds, &c.NoClaimDeadline, base.ClaimSeconds, base.NoClaimDeadline)
	inheritWindow(&c.Grace, &c.NoGrace, base.Grace, base.NoGrace)
	inheritWindow(&c.Leeway, &c.NoLeeway, base.Leeway, base.NoLeeway)
	inheritWindow(&c.MFAMaxAge, &c.ZeroMFAMaxAge, base.MFAMaxAge, base.ZeroMFAMaxAge)
	inheritWindow(&c.LoginTimebox, &c.NoLoginTimebox, base.LoginTimebox, base.NoLoginTimebox)
	inheritWindow(&c.LockoutAttempts, &c.DisableLockout, base.LockoutAttempts, base.DisableLockout)
	inheritWindow(&c.ReleaseAfter, &c.NoLockoutRelease, base.ReleaseAfter, base.NoLockoutRelease)

	if !c.DisableLogoutAll && !c.EnableLogoutAll {
		c.DisableLogoutAll = base.DisableLogoutAll
	}
	if !c.DisableAuthGates && !c.EnableAuthGates {
		c.DisableAuthGates = base.DisableAuthGates
	}
	if !c.DisableAbilities {
		c.Abilities = c.Abilities || base.Abilities || base.Hooks.AbilitiesUsing != nil
	}
	if !c.TwoFactor && !c.DisableTwoFactor {
		c.TwoFactor, c.DisableTwoFactor = base.TwoFactor, base.DisableTwoFactor
	}
	inheritWindow(&c.OTPWindow, &c.ExactOTP, base.OTPWindow, base.ExactOTP)
	c.ChallengeTTL = cmp.Or(c.ChallengeTTL, base.ChallengeTTL)
	c.RecoveryCodes = cmp.Or(c.RecoveryCodes, base.RecoveryCodes)
	c.OTPIssuer = cmp.Or(c.OTPIssuer, base.OTPIssuer)
	if c.OTP == nil {
		c.OTP = base.OTP
	}

	// Secondary guards have no enrollment or verification routes. Their
	// login and password confirmation actions still enforce these policies.
	c.EmailVerification = c.EmailVerification || base.EmailVerification
	if !c.AllowUnverified {
		c.BlockUnverified = c.BlockUnverified || base.BlockUnverified
	}
	c.AuthURL = cmp.Or(c.AuthURL, base.AuthURL)
	c.URLKey = cmp.Or(c.URLKey, base.URLKey)
	if !c.DisablePasskeys {
		c.RPName = cmp.Or(c.RPName, base.RPName)
		c.UserVerification = cmp.Or(c.UserVerification, base.UserVerification)
		inheritWindow(&c.PasskeyTTL, &c.ZeroPasskeyTTL, base.PasskeyTTL, base.ZeroPasskeyTTL)
		if c.Ceremony == nil && c.RPID == "" && c.Origins == nil {
			c.Ceremony = base.Ceremony
		}
		c.RPID = cmp.Or(c.RPID, base.RPID)
		if c.Origins == nil {
			c.Origins = slices.Clone(base.Origins)
		}
	}
	return nil
}

// An explicit zero takes precedence over a nonzero parent, and a nonzero
// override must also replace a parent's explicit-zero flag.
func inheritWindow[T ~int | ~int64](value *T, zero *bool, parent T, parentZero bool) {
	if *value == 0 && !*zero {
		*value, *zero = parent, parentZero
	}
}

func mergeLimits(base, overrides map[string]RateLimit) map[string]RateLimit {
	if len(base) == 0 {
		return maps.Clone(overrides)
	}
	limits := maps.Clone(base)
	for key, override := range overrides {
		parent := base[key]
		limits[key] = RateLimit{
			Attempts:     cmp.Or(override.Attempts, parent.Attempts),
			DecaySeconds: cmp.Or(override.DecaySeconds, parent.DecaySeconds),
		}
	}
	return limits
}
