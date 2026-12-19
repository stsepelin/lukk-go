package lukk

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/web"
)

// RateLimit overrides a named throttle. A zero value inherits its default.
type RateLimit struct {
	Attempts     int
	DecaySeconds int64
}

type TokenContext struct {
	Guard, FamilyID, Subject string
	UserID                   int64
	Pinned                   bool
}

// Hooks are local to a guard. Registration and deletion receive a Laravel
// transaction context. Return an error to roll back all writes.
type Hooks struct {
	// AuthenticateCredentials receives validated request fields, including
	// application-defined credentials. Return the local account ID or zero.
	// It is mutually exclusive with AuthenticateUsing.
	AuthenticateCredentials func(context.Context, LoginCredentials) (int64, error)
	ResponseUsing           func(*web.Request, string, *web.Response) *web.Response
	AuthenticateUsing       func(context.Context, string, string) (int64, error)
	// RegistrationRules replaces default validation. Only the returned fields
	// are passed to account creation. Keep the validator free of side effects.
	// The built-in creator checks password rules again when NFKC changes
	// the password. RegisterValidation adds to the defaults.
	RegistrationRules  func(context.Context, RegistrationInput) (map[string]any, error)
	RegisterValidation func(context.Context, map[string]any) map[string]string
	// RegistrationConflict formats a duplicate identifier message for both
	// validation and an insert race. Return "" to use the default wording.
	RegistrationConflict func(ctx context.Context, field, value string) string
	RegisterUsing        func(context.Context, *models.User, map[string]any) error
	DeleteUserUsing      func(context.Context, Principal) error
	AbilitiesUsing       func(context.Context, TokenContext) ([]string, error)
	TokenClaimsUsing     func(context.Context, TokenContext) (map[string]any, error)
	RateLimitKeyUsing    func(*web.Request) string
	OnEvent              func(context.Context, Event)
}

var identifierName = regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_]*$")

func validLoginField(name string) bool {
	return identifierName.MatchString(name) && !strings.Contains(strings.ToLower(name), "password")
}

var guardName = regexp.MustCompile("^[a-zA-Z0-9_-]{1,48}$")

func defaultGuardName(name string) string { return cmp.Or(name, "api") }

func (c *Config) defaults() error {
	c.Guard = defaultGuardName(c.Guard)
	if n, err := strconv.ParseInt(c.Guard, 10, 64); err == nil && strconv.FormatInt(n, 10) == c.Guard {
		return errors.New("guard name cannot be an integer")
	}
	if c.Path == "" {
		c.Path = "auth"
	}
	c.Path = strings.Trim(c.Path, "/")
	if !guardName.MatchString(c.Guard) || c.Path == "" || strings.ContainsAny(c.Path, "{}?# \t\r\n") {
		return errors.New("invalid guard or route prefix")
	}
	if c.CookieName == "" {
		c.CookieName = "__Host-refresh"
	}
	if c.BodyMode && c.CookieMode {
		return errors.New("conflicting refresh token transports")
	}
	if c.RehashOnLogin != nil {
		c.RehashOnLogin = new(*c.RehashOnLogin)
	}
	if c.CookieSecure != nil {
		c.CookieSecure = new(*c.CookieSecure)
	}
	if c.CookieSecure != nil && !*c.CookieSecure {
		if name, ok := strings.CutPrefix(c.CookieName, "__Host-"); ok {
			c.CookieName = name
		} else {
			c.CookieName = strings.TrimPrefix(c.CookieName, "__Secure-")
		}
	}
	if (&http.Cookie{Name: c.CookieName}).Valid() != nil {
		return errors.New("invalid refresh cookie name")
	}
	if c.DisableLogoutAll && c.EnableLogoutAll || c.DisableAuthGates && c.EnableAuthGates ||
		c.DisableAbilities && (c.Abilities || c.Hooks.AbilitiesUsing != nil) || c.AllowUnverified && c.BlockUnverified ||
		c.DisablePasskeys && (c.Ceremony != nil || c.RPID != "" || len(c.Origins) != 0) {
		return errors.New("conflicting guard feature settings")
	}
	if c.NoResetThrottle && c.ResetThrottle != 0 || c.NoClaimDeadline && c.ClaimSeconds != 0 || c.NoLockoutRelease && c.ReleaseAfter != 0 ||
		c.DisableLockout && c.LockoutAttempts != 0 || c.NoGrace && c.Grace != 0 ||
		c.NoLeeway && c.Leeway != 0 || c.ExactOTP && c.OTPWindow != 0 || c.NoLoginTimebox && c.LoginTimebox != 0 {
		return errors.New("conflicting guard window settings")
	}
	if c.Hooks.AbilitiesUsing != nil {
		c.Abilities = true
	}
	if c.ForkThreshold == 0 {
		c.ForkThreshold = 3
	}
	c.ForkThreshold = max(2, c.ForkThreshold)
	if c.ConfirmationHeader == "" {
		c.ConfirmationHeader = "X-Lukk-Confirmation"
	}
	switch c.UserVerification {
	case "":
		c.UserVerification = "required"
	case "required", "preferred", "discouraged":
	default:
		return errors.New("invalid passkey user verification setting")
	}
	if c.RPName == "" {
		c.RPName = "Lukk"
	}
	if c.OTPIssuer == "" {
		c.OTPIssuer = c.Issuer
	}
	if c.RecoveryCodes == 0 {
		c.RecoveryCodes = 8
	}
	c.RecoveryCodes = recoverySetSize(c.RecoveryCodes)
	if c.IPv6Prefix == 0 {
		c.IPv6Prefix = 64
	}
	c.IPv6Prefix = min(128, max(32, c.IPv6Prefix))
	if c.LoginTimebox == 0 && !c.NoLoginTimebox {
		c.LoginTimebox = 500 * time.Millisecond
	}
	if c.ResetTimebox == 0 && !c.NoResetTimebox {
		c.ResetTimebox = time.Second
	}
	if c.ResetThrottle < 0 || c.ResetThrottle > 315360000 {
		return errors.New("invalid reset throttle")
	}
	if c.ResetThrottle == 0 && !c.NoResetThrottle {
		c.ResetThrottle = 60
	}
	if c.Grace == 0 && !c.NoGrace {
		c.Grace = 30
	}
	if c.Leeway == 0 && !c.NoLeeway {
		c.Leeway = 5
	}
	c.Leeway = min(300, max(0, c.Leeway))
	c.NoLeeway = c.Leeway == 0
	if c.OTPWindow == 0 && !c.ExactOTP {
		c.OTPWindow = 1
	}
	// RFC 6238 §5.2 recommends at most one time step for network delay.
	c.OTPWindow = min(1, max(0, c.OTPWindow))
	c.ExactOTP = c.OTPWindow == 0
	for p, v := range map[*int64]int64{&c.ChallengeTTL: 300, &c.ConfirmationTTL: 300, &c.ResetTTL: 3600, &c.VerificationTTL: 3600} {
		if *p == 0 {
			*p = v
		}
		if *p < 1 || *p > 315360000 {
			return errors.New("invalid challenge lifetime")
		}
	}
	if c.PasskeyTTL == 0 && !c.ZeroPasskeyTTL {
		c.PasskeyTTL = 300
	}
	if c.PasskeyTTL > 315360000 || c.ZeroPasskeyTTL && c.PasskeyTTL != 0 {
		return errors.New("invalid passkey challenge lifetime")
	}
	if c.MFAMaxAge == 0 && !c.ZeroMFAMaxAge {
		c.MFAMaxAge = 86400
	}
	if c.MFAMaxAge < 0 || c.ZeroMFAMaxAge && c.MFAMaxAge != 0 {
		return errors.New("invalid multi-factor sign-in age")
	}
	if c.LoginTimebox < 0 || c.ResetTimebox < 0 || c.ReleaseAfter < 0 {
		return errors.New("invalid security settings")
	}
	c.Limits = maps.Clone(c.Limits)
	for _, limit := range c.Limits {
		if limit.Attempts < 0 || limit.DecaySeconds < 0 {
			return errors.New("invalid rate limit")
		}
	}
	c.Audience = normalizedAudience(c.Audience)
	if c.Audience == "" {
		return errors.New("empty audience")
	}
	return nil
}

// Match PHP's array_filter on the trimmed audience list before deciding
// whether to emit a scalar or an array claim.
func normalizedAudience(raw string) string {
	parts := strings.Split(raw, ",")
	out := parts[:0]
	for _, v := range parts {
		if v = strings.TrimSpace(v); v != "" && v != "0" {
			out = append(out, v)
		}
	}
	return strings.Join(out, ",")
}

func (s *Server) guardKey(value string) string {
	if s.cfg.Guard == "api" {
		return value
	}
	return s.cfg.Guard + "\x00" + value
}
func (s *Server) bucket(key string) []byte { return digest(s.guardKey(key)) }
func guardPurpose(guard, key string) string {
	if guard == "api" {
		return key
	}
	return guard + ":" + key
}
