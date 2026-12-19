//go:build integration && conformance

package lukk

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stsepelin/lukk-go/internal/settings"
	laravel "go.laravel.com"
	"go.laravel.com/cache"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
)

type defaultsTokenStore struct{ DatabaseRefreshTokens }

type defaultsBlock struct {
	Name, Domain, Path string
	Routes             bool
	Features           map[string]*bool
}

func (b defaultsBlock) config() Config {
	c := testConfig()
	c.Guard, c.Domain, c.Path, c.DisableRoutes = b.Name, b.Domain, b.Path, !b.Routes
	c.Audience = b.Name
	c.EncryptionKey = []byte(secret()[:32])
	enabled := func(key string) bool { return b.Features[key] != nil && *b.Features[key] }
	off := func(key string) bool { return b.Features[key] != nil && !*b.Features[key] }
	c.DisableChangePassword = off("change_password")
	c.DisableAccountDeletion = off("account_deletion")
	c.DisableLogoutAll, c.EnableLogoutAll = off("logout_all"), enabled("logout_all")
	c.Registration = enabled("registration")
	c.TwoFactor, c.DisableTwoFactor = enabled("two_factor"), off("two_factor")
	c.EmailVerification, c.PasswordReset = enabled("email_verification"), enabled("password_reset")
	c.AuthURL, c.ResetURL, c.URLKey = "https://example.test/auth", "https://example.test/reset", secret()
	if enabled("passkeys") {
		c.RPID, c.Origins = "example.test", []string{"https://example.test"}
	}
	return c
}

func replayMountedDefaults(t *testing.T, blocks []defaultsBlock) [][3]string {
	t.Helper()
	p := Package{Default: blocks[0].config()}
	for _, b := range blocks[1:] {
		p.Guards = append(p.Guards, b.config())
	}
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	// Only package routes belong in the manifest. Turn off the
	// framework's file endpoints without filtering any package output.
	cfg.Filesystems.Disks = map[string]config.Disk{cfg.Filesystems.Default: config.LocalDisk{Root: t.TempDir()}}
	app, err := laravel.New(laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{p}})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	routes := [][3]string{}
	for _, r := range app.Routes() {
		for _, method := range r.Methods {
			if method != "HEAD" {
				routes = append(routes, [3]string{method, r.URI, r.Domain})
			}
		}
	}
	slices.SortFunc(routes, func(a, b [3]string) int { return slices.Compare(a[:], b[:]) })
	return routes
}

func replayDefaultsCase(t *testing.T, raw json.RawMessage) any {
	t.Helper()
	parts := probeRead[[2]json.RawMessage](t, raw)
	op := probeRead[string](t, parts[0])
	input := parts[1]
	c := testConfig()
	var args []json.RawMessage
	if input[0] == '[' {
		args = probeRead[[]json.RawMessage](t, input)
	}
	val := func(i int) string { return fmt.Sprint(probeRead[any](t, args[i])) }
	n := func(i int) int { return int(settings.Integer(val(i), 0)) }
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	server := func() *Server {
		s, err := configure(c)
		must(err)
		return s
	}
	switch op {
	case "routes":
		return replayMountedDefaults(t, probeRead[[]defaultsBlock](t, input))
	case "schedule":
		cfg := laraveltest.Config()
		cfg.Database.URL = "sqlite::memory:"
		p := Package{Default: c, DisableScheduling: !probeRead[bool](t, input)}
		app := laraveltest.New(t, laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{p}})
		out := app.Command("schedule:list --json").AssertSuccessful()
		var tasks []struct{ Command, Expression string }
		must(json.Unmarshal([]byte(out.Stdout), &tasks))
		found := []string{}
		for _, task := range tasks {
			if strings.Contains(task.Command, "lukk:prune") {
				found = append(found, task.Expression)
			}
		}
		return found
	case "login", "challenge":
		c.Limits = map[string]RateLimit{}
		name := "login"
		if op == "challenge" {
			name = "two_factor"
		} else {
			c.Limits["account"] = RateLimit{Attempts: n(2)}
		}
		c.Limits[name] = RateLimit{Attempts: n(0), DecaySeconds: int64(n(1))}
		q := request{Server: server()}
		if op == "challenge" {
			max, decay := q.rate("otp:caller", 5)
			return []int64{max, decay}
		}
		max, decay := q.rate("login:caller:id", 5)
		account, _ := q.rate("account:id", 20)
		return []int64{max, decay, account}
	case "lockout":
		c.LockoutAttempts, c.ReleaseAfter = settings.Lockout(val(0), val(1))
		s := server()
		var wait any
		if probeRead[bool](t, args[2]) {
			now := s.now()
			if seconds, ok := lockoutAvailableIn(new(now.Unix()), now, s.cfg.ReleaseAfter); ok {
				wait = seconds
			}
		}
		return []any{s.cfg.LockoutAttempts, wait}
	case "recovery":
		f := setup(t, func(c *Config) {
			c.TwoFactor = true
			c.RecoveryCodes = int(settings.Integer(probeRead[string](t, input), 0))
		})
		f.register(t)
		first, err := f.EnableTwoFactor(t.Context(), "1")
		must(err)
		second, err := f.RegenerateRecoveryCodes(t.Context(), "1")
		must(err)
		return []int{len(first.RecoveryCodes), len(second)}
	case "passkeyTTL":
		c.PasskeyTTL = int64(n(0))
		q := request{Server: server()}
		lifetime := q.passkeyLifetime()
		return []bool{lifetime > int64(n(1)-1), lifetime <= int64(n(1))}
	case "verifyTTL":
		var link string
		f := setup(t, func(c *Config) {
			c.VerificationTTL = settings.Integer(probeRead[string](t, input), 0) * 60
			c.EmailVerification = true
			c.AuthURL, c.URLKey = "https://app.test/auth", secret()
			c.Notify = func(_ context.Context, _, _, value string) error { link = value; return nil }
		})
		f.register(t)
		u, err := url.Parse(link)
		must(err)
		expiry, err := strconv.ParseInt(u.Query().Get("expires"), 10, 64)
		must(err)
		return expiry - f.nowAt.Unix()
	case "notification":
		b := defaultsBlock{Name: "api", Routes: true, Features: map[string]*bool{val(0): probeRead[*bool](t, args[1])}}
		path := map[string]string{"email_verification": "/auth/email/verify/{id}/{hash}", "password_reset": "/auth/reset-password"}[val(0)]
		return slices.ContainsFunc(replayMountedDefaults(t, []defaultsBlock{b}), func(r [3]string) bool { return r[1] == path })
	case "invalidRP":
		c.EncryptionKey = []byte(secret()[:32])
		c.RPID, c.Origins = val(0), probeRead[[]string](t, args[1])
		s, err := configure(c)
		if err != nil && !strings.Contains(err.Error(), "RP ID and origins") {
			t.Fatal(err)
		}
		return err == nil && s.wa != nil
	case "rp":
		c.EncryptionKey = []byte(secret()[:32])
		c.RPID, c.RPName, c.Origins, c.UserVerification = val(0), val(1), probeRead[[]string](t, args[2]), val(3)
		options, _, err := server().wa.BeginRegistration(passkeyUser{account: &account{handle: secret(), subject: "1"}})
		must(err)
		return []any{options.Response.RelyingParty.ID, options.Response.RelyingParty.Name, options.Response.AuthenticatorSelection.UserVerification}
	case "otp":
		c.OTPWindow, c.ExactOTP = settings.OTPWindow(val(0), string(args[0]) != "null")
		c.OTPIssuer = probeRead[string](t, args[1])
		if c.OTPIssuer == "" {
			c.OTPIssuer = val(2)
		}
		s := server()
		return []any{s.cfg.OTPWindow, s.cfg.OTPIssuer}
	case "provider":
		provider := func(name string) UserProvider {
			switch name {
			case "others":
				return phpProviderSource{Driver: "eloquent", Model: "Lukk\\Tests\\Fixtures\\Admin"}.provider(t)
			case "users":
				return phpProviderSource{Driver: "eloquent", Model: "users"}.provider(t)
			case "":
				return nil
			}
			t.Fatalf("unknown provider %q", name)
			return nil
		}
		base := testConfig()
		base.Guard, base.Users, base.Registration = val(1), provider(val(2)), false
		if val(0) != base.Guard {
			c.Guard, c.Users = val(0), provider(probeRead[string](t, args[3]))
			must(c.inheritGuard(base))
		} else {
			c = base
		}
		_, admin := server().cfg.Users.(HostUsers[hostAdmin])
		return admin
	case "revokeSessions":
		f := setup(t, nil)
		f.register(t)
		_, err := f.StartSessionForSubject(t.Context(), "1", SessionOptions{})
		must(err)
		before, err := f.RefreshTokensForSubject(t.Context(), "1")
		must(err)
		must(f.RevokeSessionsForSubject(t.Context(), "1", ""))
		after, err := f.RefreshTokensForSubject(t.Context(), "1")
		must(err)
		active := 0
		for _, token := range after {
			if token.Revoked == nil {
				active++
			}
		}
		return []int{len(before), active}
	case "tokenStore":
		_, standard := server().cfg.RefreshTokens.(DatabaseRefreshTokens)
		c.RefreshTokens = defaultsTokenStore{}
		_, custom := server().cfg.RefreshTokens.(defaultsTokenStore)
		return []bool{standard, custom}
	case "merge":
		c.Guard = "other"
		c.Limits = map[string]RateLimit{"login": {Attempts: n(0), DecaySeconds: int64(n(1))}}
		c.OTPWindow = n(2)
		c.PasskeyTTL = int64(n(3))
		c.TwoFactor = probeRead[bool](t, args[4])
		c.Audience = strings.Join(probeRead[[]string](t, args[5]), ",")
		c.RPID = "example.com"
		c.Origins = probeRead[[]string](t, args[6])
		c.EncryptionKey = []byte(secret()[:32])
		must(c.inheritGuard(Config{UserVerification: val(7), OTPWindow: 1}))
		// PHP's mergeConfig returns the published window before the TOTP
		// provider applies its live limit. Check both phases independently.
		mergedWindow := c.OTPWindow
		s := server()
		if s.cfg.OTPWindow != 1 {
			t.Fatalf("effective TOTP window after merge = %d, want 1", s.cfg.OTPWindow)
		}
		q := request{Server: s}
		max, decay := q.rate("login", 5)
		ip, _ := q.rate("ip", 30)
		return []any{max, decay, ip, mergedWindow, s.cfg.RecoveryCodes, s.cfg.ChallengeTTL, s.cfg.PasskeyTTL, s.cfg.TwoFactor, s.audiences(), s.cfg.Origins, s.cfg.UserVerification, s.method.Alg()}
	case "sessionDefaults":
		return !server().cfg.DisableLogoutAll
	case "emptyDenylist":
		denied, err := (&CacheDenylist{}).Revoked(t.Context(), "", "")
		must(err)
		return denied
	case "memoryStore":
		_, err := NewCacheDenylist(cache.NewMemoryStore(), "api")
		return err == nil
	}
	t.Fatalf("unknown defaults operation %q", op)
	return nil
}
