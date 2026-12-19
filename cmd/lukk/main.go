// Command lukk runs a standalone Laravel Go auth API on loopback.
package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/stsepelin/lukk-go"
	"github.com/stsepelin/lukk-go/database/migrations"
	"github.com/stsepelin/lukk-go/internal/settings"
	"go.laravel.com/console"
	"go.laravel.com/db"
	"go.laravel.com/routing"
	"go.laravel.com/str"
	"go.laravel.com/web"
)

func main() { runCLI(log.Fatal) }

func runCLI(fatal func(...any)) {
	if err := run(); err != nil {
		fatal(err)
	}
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// Keep generated table and index names within all supported engines' limits.
var brokerName = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)

func configuration() (lukk.Config, error) {
	issuer := env("LUKK_ISSUER", "http://127.0.0.1:8000")
	c := lukk.Config{Identifier: os.Getenv("LUKK_USERNAME"), Issuer: issuer, Audience: env("LUKK_AUDIENCE", issuer), KeyID: os.Getenv("LUKK_ACTIVE_KID"), RPID: os.Getenv("LUKK_PASSKEY_RP_ID")}
	switch env("LUKK_SUBJECT_TYPE", "integer") {
	case "integer":
	case "uuid":
		c.Users = lukk.SubjectUsers{Generate: str.UUID}
	case "ulid":
		c.Users = lukk.SubjectUsers{Generate: str.ULID}
	default:
		return c, errors.New("invalid LUKK_SUBJECT_TYPE")
	}
	c.Path = env("LUKK_PATH", "auth")
	c.Domain = os.Getenv("LUKK_DOMAIN")
	c.CookieName = os.Getenv("LUKK_COOKIE_REFRESH_NAME")
	if raw, ok := os.LookupEnv("LUKK_COOKIE_SECURE"); ok {
		secure, err := strconv.ParseBool(raw)
		if err != nil && raw != "" {
			return c, errors.New("invalid LUKK_COOKIE_SECURE")
		}
		c.CookieSecure = &secure
	}
	c.Guard = os.Getenv("LUKK_GUARD")
	if name := os.Getenv("LUKK_RESET_BROKER"); name != "" {
		if !brokerName.MatchString(name) {
			return c, errors.New("invalid LUKK_RESET_BROKER")
		}
		c.ResetTokens = lukk.DatabaseResetTokens{Table: "lukk_resets_" + name}
	}
	appName := env("APP_NAME", "Laravel")
	c.RPName = env("LUKK_PASSKEY_RP_NAME", appName)
	c.UserVerification = os.Getenv("LUKK_PASSKEY_UV")
	c.OTPIssuer = env("LUKK_2FA_ISSUER", appName)
	if raw := os.Getenv("LUKK_REHASH_ON_LOGIN"); raw != "" {
		rehash, err := strconv.ParseBool(raw)
		if err != nil {
			return c, errors.New("invalid LUKK_REHASH_ON_LOGIN")
		}
		c.RehashOnLogin = &rehash
	}
	c.PasswordDriver = os.Getenv("LUKK_PASSWORD_DRIVER")
	c.ConfirmationHeader = os.Getenv("LUKK_CONFIRM_HEADER")
	for key, target := range map[string]*bool{
		"LUKK_MIGRATE_BCRYPT":          &c.MigrateBcrypt,
		"LUKK_LOWERCASE_IDENTIFIERS":   &c.LowercaseIdentifiers,
		"LUKK_LOCAL_SESSIONS_ONLY":     &c.LocalSessionsOnly,
		"LUKK_FEAT_EMAIL_VERIFICATION": &c.EmailVerification,
		"LUKK_FEAT_PASSWORD_RESET":     &c.PasswordReset,
		"LUKK_VERIFY_BLOCK_LOGIN":      &c.BlockUnverified,
		"LUKK_RESET_REVOKE_PASSKEYS":   &c.RevokePasskeysOnReset,
		"LUKK_COOKIE_MODE":             &c.CookieMode,
		"LUKK_FEAT_2FA":                &c.TwoFactor,
		"LUKK_FEAT_REGISTRATION":       &c.Registration,
		"LUKK_FEAT_ABILITIES":          &c.Abilities,
	} {
		v, err := strconv.ParseBool(env(key, "false"))
		if err != nil {
			return c, fmt.Errorf("invalid %s", key)
		}
		*target = v
	}
	c.DisableTwoFactor = os.Getenv("LUKK_FEAT_2FA") != "" && !c.TwoFactor
	if err := configureNotifications(&c); err != nil {
		return c, err
	}
	for key, disabled := range map[string]*bool{
		"LUKK_RESET_REVOKE_SESSIONS": &c.PreserveSessionsOnReset,
		"LUKK_FEAT_LOGOUT_ALL":       &c.DisableLogoutAll,
		"LUKK_FEAT_ACCOUNT_DELETION": &c.DisableAccountDeletion,
		"LUKK_FEAT_CHANGE_PASSWORD":  &c.DisableChangePassword,
		"LUKK_FEAT_GATE_AUTH_ROUTES": &c.DisableAuthGates,
		"LUKK_REGISTER_LOGIN":        &c.RegisterOnly,
	} {
		v, err := strconv.ParseBool(env(key, "true"))
		if err != nil {
			return c, fmt.Errorf("invalid %s", key)
		}
		*disabled = !v
	}
	for key, target := range map[string]*int{
		"LUKK_ARGON_MEMORY":           &c.Argon2id.Memory,
		"LUKK_ARGON_TIME":             &c.Argon2id.Time,
		"LUKK_ARGON_THREADS":          &c.Argon2id.Threads,
		"BCRYPT_ROUNDS":               &c.PasswordCost,
		"LUKK_2FA_RECOVERY_CODES":     &c.RecoveryCodes,
		"LUKK_RATE_LIMIT_IPV6_PREFIX": &c.IPv6Prefix,
	} {
		v, err := strconv.Atoi(env(key, "0"))
		if err != nil {
			return c, fmt.Errorf("invalid %s", key)
		}
		*target = v
	}
	c.Limits = map[string]lukk.RateLimit{}
	for name, prefix := range map[string]string{
		"login": "LOGIN", "ip": "LOGIN_IP", "account": "LOGIN_ACCOUNT", "two_factor": "2FA", "confirm": "CONFIRM", "refresh": "REFRESH", "passkeys": "PASSKEY", "email_verification": "VERIFY", "password_reset": "RESET", "registration": "REGISTER",
	} {
		key := "LUKK_" + prefix + "_MAX_ATTEMPTS"
		attempts, err := strconv.Atoi(env(key, "0"))
		if err != nil || attempts < 0 {
			return c, fmt.Errorf("invalid %s", key)
		}
		if name == "ip" || name == "account" {
			prefix = "LOGIN"
		}
		key = "LUKK_" + prefix + "_DECAY"
		decay, err := strconv.ParseInt(env(key, "0"), 10, 32)
		if err != nil || decay < 0 {
			return c, fmt.Errorf("invalid %s", key)
		}
		if attempts != 0 || decay != 0 {
			c.Limits[name] = lukk.RateLimit{Attempts: attempts, DecaySeconds: decay}
		}
	}
	for key, box := range map[string]struct {
		delay    *time.Duration
		disabled *bool
	}{
		"LUKK_LOGIN_TIMEBOX_MICROS": {&c.LoginTimebox, &c.NoLoginTimebox},
		"LUKK_RESET_TIMEBOX_MICROS": {&c.ResetTimebox, &c.NoResetTimebox},
	} {
		if raw := os.Getenv(key); raw != "" {
			us, err := strconv.ParseUint(raw, 10, 63)
			if err != nil || us > uint64((1<<63-1)/time.Microsecond) {
				return c, fmt.Errorf("invalid %s", key)
			}
			*box.delay = time.Duration(us) * time.Microsecond
			*box.disabled = us == 0
		}
	}
	c.ForkThreshold = max(2, int(settings.Integer(os.Getenv("LUKK_FORK_THRESHOLD"), 3)))
	c.NoGrace = os.Getenv("LUKK_GRACE") == "0"
	c.NoResetThrottle = os.Getenv("LUKK_RESET_THROTTLE") == "0"
	if _, set := os.LookupEnv("LUKK_RATE_LIMIT_IPV6_PREFIX"); set && c.IPv6Prefix == 0 {
		c.IPv6Prefix = 32
	}
	c.OTPWindow, c.ExactOTP = settings.OTPWindow(os.LookupEnv("LUKK_2FA_WINDOW"))
	// A positive attempt cap historically opted in. Explicitly enabling
	// the feature also permits an omitted cap (100) or literal zero (1).
	cap := os.Getenv("LUKK_LOCKOUT_MAX_ATTEMPTS")
	enabled := false
	if flag := os.Getenv("LUKK_FEAT_LOCKOUT"); flag != "" {
		var err error
		enabled, err = strconv.ParseBool(flag)
		if err != nil {
			return c, errors.New("invalid LUKK_FEAT_LOCKOUT")
		}
	} else if cap != "" {
		attempts, err := strconv.Atoi(cap)
		if err != nil || attempts < 0 {
			return c, errors.New("invalid LUKK_LOCKOUT_MAX_ATTEMPTS")
		}
		enabled = attempts > 0
	}
	c.LockoutAttempts, c.ReleaseAfter = settings.Lockout(cap, os.Getenv("LUKK_LOCKOUT_RELEASE_AFTER"))
	if !enabled {
		c.LockoutAttempts = 0
	}
	if os.Getenv("LUKK_2FA_RECOVERY_CODES") != "" && c.RecoveryCodes == 0 {
		c.RecoveryCodes = 1
	}
	for key, target := range map[string]*int64{
		"LUKK_2FA_CHALLENGE_TTL":   &c.ChallengeTTL,
		"LUKK_RESET_TTL":           &c.ResetTTL,
		"LUKK_RESET_THROTTLE":      &c.ResetThrottle,
		"LUKK_CONFIRM_TTL":         &c.ConfirmationTTL,
		"LUKK_CONFIRM_MFA_MAX_AGE": &c.MFAMaxAge,
		"LUKK_REFRESH_TTL":         &c.RefreshTTL,
		"LUKK_GRACE":               &c.Grace,
	} {
		v, err := strconv.ParseInt(env(key, "0"), 10, 64)
		if err != nil {
			return c, fmt.Errorf("invalid %s", key)
		}
		*target = v
	}
	c.AccessTTL = settings.Integer(os.Getenv("LUKK_ACCESS_TTL"), 900)
	c.ClaimSeconds = max(0, settings.Integer(os.Getenv("LUKK_CLAIM_SECONDS"), 0))
	if raw := os.Getenv("LUKK_LEEWAY"); raw != "" {
		c.Leeway = settings.Integer(raw, 5)
		c.NoLeeway = c.Leeway == 0
	}
	// PHP treats a malformed passkey lifetime as an explicit zero.
	if raw, set := os.LookupEnv("LUKK_PASSKEY_CHALLENGE_TTL"); set {
		if ttl, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); err == nil {
			c.PasskeyTTL = ttl
		}
		c.ZeroPasskeyTTL = c.PasskeyTTL == 0
	}
	c.ZeroMFAMaxAge = c.MFAMaxAge == 0 && os.Getenv("LUKK_CONFIRM_MFA_MAX_AGE") != ""
	if origins := os.Getenv("LUKK_PASSKEY_ORIGINS"); origins != "" {
		for _, origin := range strings.Split(origins, ",") {
			c.Origins = append(c.Origins, strings.TrimSpace(origin))
		}
	}
	policy, err := loadPasswordPolicy(os.Getenv("LUKK_PASSWORD_BLOCKLIST_FILE"))
	if err != nil {
		return c, err
	}
	c.PasswordPolicy = policy
	if key := os.Getenv("LUKK_ENCRYPTION_KEY"); key != "" {
		c.EncryptionKey, err = base64.StdEncoding.DecodeString(key)
		if err != nil {
			return c, errors.New("LUKK_ENCRYPTION_KEY must be base64")
		}
	}
	c.Algorithm = env("LUKK_ALGORITHM", "HS256")
	c.SigningKey, err = signingKey(c.Algorithm)
	return c, err
}

func migrateBroker(ctx context.Context, d *db.DB, store lukk.DatabaseResetTokens) error {
	migration := db.Migration{Name: "2026_12_18_000012_create_" + store.Table, Run: func(ctx context.Context) error {
		return migrations.CreateResetTokens(ctx, store.Table)
	}}
	_, err := (db.Migrator{DB: d, Migrations: []db.Migration{migration}}).Migrate(ctx)
	return err
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	c := console.New(os.Stdin, os.Stdout, os.Stderr)
	args := os.Args[1:]
	if len(args) > 0 && args[0] != "lukk:release" && args[0] != "lukk:prune" {
		return lukk.RunCommand(ctx, nil, args, c)
	}
	cfg, err := configuration()
	if err != nil {
		return err
	}
	var transport *tls.Config
	if len(args) == 0 {
		transport, err = listenerTLS()
		if err != nil {
			return err
		}
	}
	db, err := database()
	if err != nil {
		return err
	}
	defer db.Close()
	auth, err := lukk.NewWithDatabase(db, cfg)
	if err != nil {
		return err
	}
	if err = lukk.MigrateDatabase(ctx, db); err != nil {
		return err
	}
	if store, ok := cfg.ResetTokens.(lukk.DatabaseResetTokens); ok {
		if err = migrateBroker(ctx, db, store); err != nil {
			return err
		}
	}
	if len(args) > 0 {
		return lukk.RunCommand(ctx, auth, args, c)
	}
	if err = auth.Prune(ctx, 30); err != nil {
		return err
	}
	routes := routing.New()
	auth.Routes(routes.Prefix("/" + strings.Trim(cfg.Path, "/")))
	routes.Get("/user", auth.User())
	handler, err := routes.Handler()
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              "127.0.0.1:" + env("LUKK_PORT", "8000"),
		Handler:           &web.Kernel{Handler: handler, Health: "/up"},
		TLSConfig:         transport,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      35 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32768,
	}
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	return serve(ctx, srv, ticker.C, auth.Prune)
}

func serve(ctx context.Context, srv *http.Server, ticks <-chan time.Time, prune func(context.Context, int) error) error {
	done := make(chan error, 1)
	go func() {
		listener, err := net.Listen("tcp", srv.Addr)
		if err != nil {
			done <- err
			return
		}
		log.Printf("Lukk listening on %s", listener.Addr())
		done <- serveHTTP(srv, listener)
	}()
	for {
		select {
		case <-ctx.Done():
			deadline, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			err := srv.Shutdown(deadline)
			<-done
			return err
		case err := <-done:
			return err
		case <-ticks:
			if err := prune(ctx, 30); err != nil {
				log.Printf("prune failed: %v", err)
			}
		}
	}
}

func database() (*db.DB, error) {
	if url := os.Getenv("LUKK_DATABASE_URL"); url != "" {
		return lukk.Connect(url)
	}
	filename := env("LUKK_DB", "lukk.sqlite")
	if err := ensureDatabaseFile(filename); err != nil {
		return nil, err
	}
	return lukk.Connect("sqlite:" + filename)
}

// Create SQLite files with private permissions before handing them to the driver.
func ensureDatabaseFile(filename string) error {
	file, err := os.OpenFile(filename, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	return file.Close()
}
