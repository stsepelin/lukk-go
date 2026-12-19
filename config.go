package lukk

import (
	"bytes"
	"cmp"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rsa"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/golang-jwt/jwt/v5"
	"go.laravel.com/db"
	"go.laravel.com/hash"
	"go.laravel.com/urls"
	"go.laravel.com/validation"
	_ "modernc.org/sqlite"
)

// Config applies to one authentication realm. TTLs and windows are in seconds.
type Config struct {
	Responses Responses
	// CookieSecure defaults to true. Use false only for local HTTP.
	CookieSecure *bool
	// BodyMode opts an additional guard out of inherited cookie mode.
	BodyMode bool
	// Additional guards inherit omitted session settings. These flags select
	// explicit zero or false overrides where Go's zero value means omitted.
	NoClaimDeadline, NoLockoutRelease, DisableLockout  bool
	DisableAbilities, AllowUnverified, DisablePasskeys bool
	EnableLogoutAll, EnableAuthGates                   bool

	Users         UserProvider
	TokenIssuer   TokenIssuer
	TokenVerifier TokenVerifier
	// LocalSessionsOnly requires a live local refresh family for every
	// authenticated request, even for JWTs signed by a trusted co-issuer.
	LocalSessionsOnly bool
	// LowercaseIdentifiers folds stored and submitted identifiers for hosts
	// that previously relied on the Go package's lowercase convention.
	LowercaseIdentifiers bool
	Denylist             RevocationStore
	RefreshTokens        RefreshTokenRepository
	ResetThrottle        int64 // seconds between reset links, defaults to 60
	NoResetThrottle      bool
	ResetTokens          ResetTokenRepository
	ResetConnection      string
	ResetDatabase        *db.DB
	Lockouts             LockoutRepository
	Passkeys             PasskeyRepository
	OTP                  TwoFactorProvider
	Ceremony             WebAuthnCeremony
	Connection           string

	// DisableTwoFactor explicitly permits a first factor alone even for
	// enrolled accounts. The zero value never drops an inherited challenge.
	DisableTwoFactor bool
	// WildcardDomain mounts this guard on any host, overriding an inherited
	// Domain. It cannot be combined with a nonempty Domain.
	WildcardDomain                                                                                   bool
	Guard, Path, Domain, CookieName                                                                  string
	DisableRoutes, DisableLogoutAll, DisableChangePassword, DisableAccountDeletion, DisableAuthGates bool
	PreserveSessionsOnReset, RevokePasskeysOnReset                                                   bool

	RPName, UserVerification, OTPIssuer, ConfirmationHeader                                               string
	ChallengeTTL, ConfirmationTTL, PasskeyTTL, MFAMaxAge, ResetTTL, VerificationTTL, ReleaseAfter, Leeway int64

	ForkThreshold, RecoveryCodes, IPv6Prefix, OTPWindow        int
	NoGrace, NoLeeway, ExactOTP, ZeroMFAMaxAge, ZeroPasskeyTTL bool
	NoLoginTimebox, NoResetTimebox                             bool
	LoginTimebox, ResetTimebox                                 time.Duration
	Limits                                                     map[string]RateLimit
	Hooks                                                      Hooks

	Issuer, Audience string
	Identifier       string
	// Algorithm pins one JWT method. Omit for HS256, RS256 or the
	// ECDSA method corresponding to the signing key's curve.
	Algorithm string
	// SigningKey is a random []byte, *rsa.PrivateKey, *ecdsa.PrivateKey or *mldsa.PrivateKey.
	SigningKey any
	KeyID      string
	// Previous public keys of the same algorithm, indexed by kid.
	Previous                                                     map[string]any
	EncryptionKey                                                []byte
	AccessTTL, RefreshTTL, Grace, ClaimSeconds                   int64
	CookieMode, Registration, RegisterOnly, Abilities, TwoFactor bool
	BlockUnverified, EmailVerification, PasswordReset            bool
	// Passkeys are enabled by supplying both RPID and Origins.
	RPID    string
	Origins []string
	// AuthURL includes the auth prefix. ResetURL is the frontend reset page.
	AuthURL, ResetURL, VerifiedURL string
	URLKey                         string
	Notify                         func(ctx context.Context, email, kind, link string) error
	LockoutAttempts                int
	// RateMultiplier accommodates trusted BFF deployments.
	RateMultiplier int
	// PasswordDriver selects "argon2id" or "bcrypt" for new credentials.
	// Standalone servers default to Argon2id unless PasswordCost is set.
	// Laravel packages inherit bcrypt rounds for host compatibility.
	PasswordDriver string
	PasswordCost   int
	Argon2id       Argon2idOptions
	// MigrateBcrypt upgrades existing bcrypt rows on successful password
	// login only when Argon2id and RehashOnLogin are enabled.
	MigrateBcrypt bool
	// PasswordPolicy overrides Laravel's application rule for new passwords.
	// The rule receives the normalized spelling. RegistrationRules replaces
	// the default registration policy, including this rule.
	PasswordPolicy validation.Rule
	// RehashOnLogin defaults to true. A false value leaves existing hashes
	// unchanged even when PasswordCost increases.
	RehashOnLogin *bool
	OnReuse       func(familyID string)
}

type Server struct {
	passkeyGuard string
	db           *db.DB
	extra        bool
	registry     *Guards
	cfg          Config
	issuer       TokenIssuer
	method       jwt.SigningMethod
	keys         map[string]any
	box          cipher.AEAD
	wa           WebAuthnCeremony
	links        *urls.Generator
	dummy        []byte
	now          func() time.Time
}

// Open opens a local SQLite file. Immediate transactions serialize the
// decision to rotate with revocations across connections and processes.
func Open(filename string) (*sql.DB, error) {
	absolute, err := filepath.Abs(filename)
	if err != nil || strings.ContainsRune(absolute, 0) {
		return nil, &os.PathError{Op: "open", Path: filename, Err: cmp.Or(err, os.ErrInvalid)}
	}
	u := url.URL{Scheme: "file", Path: absolute}
	db, err := sql.Open("sqlite", u.String()+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(10000)&_txlock=immediate")
	if err == nil {
		db.SetMaxOpenConns(4)
	}
	return db, err
}

func New(pool *sql.DB, c Config) (*Server, error) {
	d, err := wrap(pool)
	if err != nil {
		return nil, err
	}
	return NewWithDatabase(d, c)
}

func NewWithDatabase(db *db.DB, c Config) (*Server, error) {
	if db == nil {
		return nil, errors.New("database is required")
	}
	s, err := configure(c)
	if err != nil {
		return nil, err
	}
	if c.Connection != "" {
		return nil, errors.New("named guard connections require a Laravel application, pass the selected database to a standalone server")
	}
	if c.ResetConnection != "" {
		return nil, errors.New("named reset connections require a Laravel application, use ResetDatabase for a standalone server")
	}
	if host, ok := s.cfg.Users.(hostAccounts); ok && host.directory().name != "" {
		return nil, errors.New("named host connections require a Laravel application, use HostUsers.Database for a standalone server")
	}
	s.db = db
	return s, nil
}

// Leeway returns the effective clock tolerance for token verification and revocation.
func (s *Server) Leeway() time.Duration { return time.Duration(s.cfg.Leeway) * time.Second }

func (s *Server) hasher() hash.Hasher { return hash.Hasher{Rounds: s.cfg.PasswordCost} }

func configure(c Config) (*Server, error) {
	if c.Issuer == "" || c.Audience == "" {
		return nil, errors.New("database, issuer and audience are required")
	}
	if err := c.defaults(); err != nil {
		return nil, err
	}
	if c.TwoFactor && c.DisableTwoFactor {
		return nil, errors.New("conflicting two-factor settings")
	}
	if c.WildcardDomain && c.Domain != "" {
		return nil, errors.New("wildcard domain conflicts with configured domain")
	}
	if c.Users == nil {
		c.Users = DatabaseUsers{}
	}
	if missingProvider(c.Users) {
		return nil, errors.New("nil user provider")
	}
	if host, ok := c.Users.(interface{ validateHost(Config) error }); ok {
		if err := host.validateHost(c); err != nil {
			return nil, err
		}
	}
	// A typed nil in an interface would suppress the default adapter and
	// panic on first use, including on security-critical reads.
	for _, adapter := range []struct {
		name  string
		value any
	}{
		{"token issuer", c.TokenIssuer}, {"token verifier", c.TokenVerifier},
		{"denylist", c.Denylist}, {"refresh token repository", c.RefreshTokens},
		{"reset token repository", c.ResetTokens}, {"lockout repository", c.Lockouts},
		{"passkey repository", c.Passkeys}, {"two-factor provider", c.OTP},
		{"WebAuthn ceremony", c.Ceremony}, {"password policy", c.PasswordPolicy},
	} {
		if adapter.value != nil && missingProvider(adapter.value) {
			return nil, errors.New("nil " + adapter.name)
		}
	}
	switch store := c.ResetTokens.(type) {
	case nil:
		c.ResetTokens = DatabaseResetTokens{}
	case *DatabaseResetTokens:
		c.ResetTokens = *store
	}
	if err := c.validateResetStore(); err != nil {
		return nil, err
	}
	if c.Lockouts == nil {
		c.Lockouts = DatabaseLockouts{}
	}
	if c.Passkeys == nil {
		c.Passkeys = DatabasePasskeys{}
	}
	if c.OTP == nil {
		c.OTP = TOTPProvider{}
	}
	if c.Identifier == "" {
		c.Identifier = "email"
	}
	if !validLoginField(c.Identifier) {
		return nil, errors.New("login identifier must be a plain field name that does not contain password")
	}
	if c.Hooks.AuthenticateCredentials != nil && c.Hooks.AuthenticateUsing != nil {
		return nil, errors.New("configure only one login authenticator")
	}
	if c.Hooks.RegistrationRules != nil && c.Hooks.RegisterValidation != nil {
		return nil, errors.New("configure only one registration validator")
	}
	if c.AccessTTL == 0 {
		c.AccessTTL = 900
	}
	if c.RefreshTTL == 0 {
		c.RefreshTTL = 2592000
	}

	if c.KeyID == "" {
		c.KeyID = "default"
	}
	if c.RateMultiplier == 0 {
		c.RateMultiplier = 1
	}
	if err := c.passwordDefaults(); err != nil {
		return nil, err
	}
	if c.AccessTTL < 1 || c.RefreshTTL < 1 || c.Grace < 0 || c.ClaimSeconds < 0 || c.RateMultiplier < 1 || c.PasswordCost < 4 || c.PasswordCost > maxPasswordCost || c.LockoutAttempts < 0 {
		return nil, errors.New("invalid lifetime, rate or password cost")
	}
	// Keep the typed zero as the disabled state. The PHP provider caps
	// enabled lockouts at one hundred consecutive failures.
	c.LockoutAttempts = min(100, c.LockoutAttempts)
	// An original access token must expire before the claim deadline.
	if c.ClaimSeconds > 0 {
		c.ClaimSeconds = max(c.ClaimSeconds, 60, c.AccessTTL+c.Leeway)
	}
	if c.BlockUnverified && !c.EmailVerification {
		return nil, errors.New("email verification required to block unverified logins")
	}
	if (c.EmailVerification || c.PasswordReset) && c.Notify == nil {
		return nil, errors.New("notification handler required")
	}
	for _, item := range []struct {
		link                 string
		required, allowQuery bool
	}{{c.AuthURL, c.EmailVerification, false}, {c.ResetURL, c.PasswordReset, true}, {c.VerifiedURL, c.VerifiedURL != "", true}} {
		link := item.link
		if !item.required {
			continue
		}
		u, err := url.Parse(link)
		if err != nil || u.Host == "" || !item.allowQuery && (u.RawQuery != "" || u.ForceQuery) || u.Fragment != "" || u.User != nil || !(u.Scheme == "https" || u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1")) {
			return nil, errors.New("invalid notification URL")
		}
	}
	// The host may clear key buffers or reuse an origin list after boot.
	if key, ok := c.SigningKey.([]byte); ok {
		c.SigningKey = bytes.Clone(key)
	}
	c.EncryptionKey = bytes.Clone(c.EncryptionKey)
	c.Origins = slices.Clone(c.Origins)
	s := &Server{cfg: c, keys: map[string]any{}, now: time.Now}
	if s.cfg.RefreshTokens == nil {
		s.cfg.RefreshTokens = DatabaseRefreshTokens{now: func() time.Time { return s.now() }}
	}
	if c.EmailVerification {
		if len(c.URLKey) < 32 || c.URLKey == string(c.EncryptionKey) {
			return nil, errors.New("email verification requires an independent URL signing key of at least 32 bytes")
		}
		u, _ := url.Parse(c.AuthURL)
		s.links = &urls.Generator{Root: u.Scheme + "://" + u.Host, Key: c.URLKey, Now: func() time.Time { return s.now() }}
	}
	switch key := c.SigningKey.(type) {
	case []byte:
		method := jwt.SigningMethodHS256
		switch c.Algorithm {
		case "", "HS256":
		case "HS384":
			method = jwt.SigningMethodHS384
		case "HS512":
			method = jwt.SigningMethodHS512
		default:
			return nil, errors.New("algorithm does not match HMAC signing key")
		}
		if len(key) < method.Hash.Size() || len(c.Previous) > 0 || bytes.Equal(key, c.EncryptionKey) || string(key) == c.URLKey {
			return nil, errors.New("HMAC requires an independent key at least as long as its digest and no public keys")
		}
		s.method = method
		s.keys[""] = key
	case *mldsa.PrivateKey:
		if !validMLDSAPrivate(key) {
			return nil, errors.New("invalid ML-DSA private key")
		}
		s.keys[c.KeyID] = key.PublicKey()
	case *rsa.PrivateKey:
		if key == nil || key.N == nil || key.Validate() != nil {
			return nil, errors.New("invalid RSA private key")
		}
		s.keys[c.KeyID] = &key.PublicKey
	case *ecdsa.PrivateKey:
		if key == nil || key.D == nil {
			return nil, errors.New("invalid ECDSA private key")
		}
		method, err := publicMethod(&key.PublicKey, c.Algorithm)
		if err != nil {
			return nil, err
		}
		scalar, err := key.Bytes()
		if err != nil {
			return nil, errors.New("invalid ECDSA private key")
		}
		derived, err := ecdsa.ParseRawPrivateKey(key.Curve, scalar)
		if err != nil || !derived.PublicKey.Equal(&key.PublicKey) {
			return nil, errors.New("inconsistent ECDSA signing key")
		}
		s.method = method
		s.keys[c.KeyID] = &key.PublicKey
	default:
		return nil, errors.New("unsupported signing key")
	}
	if s.method == nil {
		method, err := publicMethod(s.keys[c.KeyID], c.Algorithm)
		if err != nil {
			return nil, err
		}
		s.method = method
	}
	s.cfg.Algorithm = s.method.Alg()
	s.issuer = c.TokenIssuer
	if s.issuer == nil {
		s.issuer = JWTIssuer{SigningKey: c.SigningKey}
	}
	for kid, pub := range c.Previous {
		if kid == "" || kid == c.KeyID {
			return nil, errors.New("invalid previous key ID")
		}
		if method, err := publicMethod(pub, s.method.Alg()); err != nil || method != s.method {
			return nil, errors.New("invalid previous verification key")
		}
		s.keys[kid] = pub
	}
	var err error
	if c.Ceremony != nil {
		s.wa = c.Ceremony
	} else if c.RPID != "" || len(c.Origins) > 0 {
		if c.RPID == "" || len(c.Origins) == 0 {
			return nil, errors.New("passkeys require RP ID and origins")
		}
		timeout := time.Duration(max(0, c.PasskeyTTL)) * time.Second
		limits := webauthn.TimeoutConfig{Timeout: timeout, TimeoutUVD: timeout}
		s.wa, err = webauthn.New(&webauthn.Config{
			RPID: c.RPID, RPDisplayName: c.RPName, RPOrigins: c.Origins,
			Timeouts:               webauthn.TimeoutsConfig{Registration: limits, Login: limits},
			AuthenticatorSelection: protocol.AuthenticatorSelection{UserVerification: protocol.UserVerificationRequirement(c.UserVerification), ResidentKey: protocol.ResidentKeyRequirementRequired},
		})
		if err != nil {
			return nil, err
		}
	}
	if c.TwoFactor || s.wa != nil || len(c.EncryptionKey) != 0 {
		s.box, err = encryptionBox(c.EncryptionKey)
		if err != nil || len(c.EncryptionKey) != 32 {
			return nil, errors.New("an independent 32-byte encryption key is required")
		}
	}
	dummy, err := s.makePassword(context.Background(), secret())
	s.dummy = []byte(dummy)
	return s, err
}

func encryptionBox(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}
