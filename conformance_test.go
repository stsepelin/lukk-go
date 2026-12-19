//go:build conformance

package lukk

import (
	"context"
	"log/slog"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"go.laravel.com/auth"
	"go.laravel.com/routing"
	"go.laravel.com/web"
	"golang.org/x/crypto/bcrypt"
)

// Keep the fixture's intentionally unauthenticated helpers in a test binary.
func TestClient(t *testing.T) {
	for _, algo := range []string{"HS256", "ES256", "ES384", "RS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		for _, direct := range []bool{false, true} {
			name := algo + "/cookie=" + strconv.FormatBool(direct)
			t.Run(name, func(t *testing.T) { conformance(t, algo, direct, true, "") })
		}
	}
	t.Run("minimal", func(t *testing.T) { conformance(t, "HS256", false, false, "") })
}

func conformance(t *testing.T, algo string, direct, features bool, browser string) {
	ts := httptest.NewUnstartedServer(nil)
	t.Cleanup(ts.Close)
	root := "http://" + ts.Listener.Addr().String()
	var last atomic.Value
	cfg := Config{Issuer: root, Audience: root, AuthURL: root + "/auth", URLKey: secret(), CookieMode: direct, PasswordCost: 4,
		RateMultiplier: 1000, SigningKey: []byte(secret()), EncryptionKey: []byte(secret()[:32]),
		Abilities: features, TwoFactor: features, EmailVerification: features,
		Notify: func(_ context.Context, _, _, link string) error { last.Store(link); return nil },
	}
	if features {
		cfg.RPID = "localhost"
		cfg.Origins = []string{"http://localhost:8000"}
	}
	if browser != "" {
		origin := "https://localhost:3100"
		if direct {
			origin = "https://localhost:8443"
		}
		cfg.Origins = []string{origin}
		cfg.VerifiedURL = origin + "/verified"
	}
	var err error
	if algo != "HS256" {
		cfg.Algorithm = algo
		cfg.SigningKey, err = generateSigningKey(algo)
	}
	if err != nil {
		t.Fatal(err)
	}
	db, err := Open(filepath.Join(t.TempDir(), "fixture.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = Migrate(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	s, err := New(db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	password, err := bcrypt.GenerateFromPassword([]byte("password"), cfg.PasswordCost)
	if err != nil {
		t.Fatal(err)
	}
	for i, email := range []string{"user@example.com", "2fa@example.com", "unverified@example.com"} {
		handle := secret()
		var verified, confirmed any
		var encrypted []byte
		if i != 2 {
			verified = s.now().Unix()
		}
		if i == 1 && features {
			confirmed = verified
			encrypted = s.box.Seal(nil, nil, []byte("JBSWY3DPEHPK3PXP"), []byte(handle))
		}
		if _, err = db.Exec("INSERT INTO lukk_users(email,password,handle,verified,confirmed,totp,scope) VALUES(?,?,?,?,?,?,'orders.read billing.*')", email, password, handle, verified, confirmed, encrypted); err != nil {
			t.Fatal(err)
		}
	}
	r := routing.New()
	s.Routes(r.Prefix("/auth"))
	r.Get("/user", s.User())
	r.Get("/conformance/live-sessions", func(req *web.Request) *web.Response {
		var live int
		if err := db.QueryRow("SELECT count(*) FROM lukk_families WHERE user_id=(SELECT id FROM lukk_users WHERE email=?) AND revoked IS NULL AND expires>?", req.URL.Query().Get("email"), s.now().Unix()).Scan(&live); err != nil {
			return web.Fail(err)
		}
		return web.JSON(object{"live": live})
	})
	r.Get("/conformance/last-verification-url", func(*web.Request) *web.Response { return web.JSON(object{"url": last.Load()}) })
	r.Get("/conformance/user-verified", func(req *web.Request) *web.Response {
		var verified bool
		if err := db.QueryRow("SELECT verified IS NOT NULL FROM lukk_users WHERE email=?", req.URL.Query().Get("email")).Scan(&verified); err != nil {
			return web.Fail(err)
		}
		return web.JSON(object{"verified": verified})
	})
	r.Get("/conformance/ephemeral-user", func(*web.Request) *web.Response {
		email := secret()[:12] + "@example.com"
		email = strings.ToLower(email)
		var id int64
		if err := db.QueryRow("INSERT INTO lukk_users(email,password,handle,verified) VALUES(?,?,?,?) RETURNING id", email, password, secret(), s.now().Unix()).Scan(&id); err != nil {
			return web.Fail(err)
		}
		return web.JSON(object{"id": id, "email": email, "password": "password"})
	})
	if features {
		r.Get("/conformance/pinned-token", func(req *web.Request) *web.Response {
			params := req.URL.Query()
			var grant []string
			if params.Has("abilities") {
				grant = strings.Split(params.Get("abilities"), ",")
			}
			uid, _ := strconv.ParseInt(params.Get("user"), 10, 64)
			if uid == 0 {
				uid = 1
			}
			pair, err := s.StartSession(req, uid, grant)
			if err != nil {
				return web.Fail(err)
			}
			return web.JSON(pair)
		})
		for route, required := range map[string][]string{"any": {"orders.read", "orders.write"}, "all": {"orders.read", "orders.write"}, "prefix": {"billing.view"}, "bare-namespace": {"billing"}, "wildcard-check": {"orders.*"}, "denied": {"admin.impersonate"}} {
			gate := RequireAbility
			if route == "all" {
				gate = RequireAbilities
			}
			r.Middleware(auth.Via(s.Authenticate), gate(required...)).Get("/gated/"+route, func(*web.Request) *web.Response {
				return web.JSON(object{"ok": true})
			})
		}
	}
	h, err := r.Handler()
	if err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = &web.Kernel{Handler: h, Health: "/up", Logger: slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))}
	ts.Start()
	if browser != "" {
		runBrowser(t, root, browser)
		return
	}
	cmd := exec.CommandContext(t.Context(), "pnpm", "--filter", "lukk-core", "test:conformance")
	cmd.Dir = "../lukk-js"
	flag := strconv.FormatBool(features)
	cmd.Env = append(os.Environ(), "LUKK_URL="+cfg.AuthURL, "LUKK_ALGORITHM="+algo, "LUKK_COOKIE_MODE="+strconv.FormatBool(direct), "LUKK_FEAT_EMAIL="+flag, "LUKK_FEAT_PASSKEYS="+flag, "LUKK_FEAT_2FA="+flag, "LUKK_FEAT_ABILITIES="+flag)
	out, err := cmd.CombinedOutput()
	t.Log(string(out))
	if err != nil || strings.Contains(string(out), "skipping abilities") {
		t.Fatalf("client conformance failed: %v", err)
	}
}

func TestNuxt(t *testing.T) {
	if os.Getenv("LUKK_RUN_NUXT") != "1" {
		t.Skip("set LUKK_RUN_NUXT=1 to run Playwright")
	}
	for _, mode := range []string{"bff", "spa", "ssg"} {
		t.Run(mode, func(t *testing.T) { conformance(t, "HS256", mode != "bff", true, mode) })
	}
	t.Run("bff-ml-dsa", func(t *testing.T) { conformance(t, "ML-DSA-44", false, true, "bff") })
}

func runBrowser(t *testing.T, root, mode string) {
	dir := t.TempDir()
	key, cert := filepath.Join(dir, "key.pem"), filepath.Join(dir, "cert.pem")
	if out, err := exec.CommandContext(t.Context(), "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=localhost").CombinedOutput(); err != nil {
		t.Fatalf("TLS fixture: %v %s", err, out)
	}
	app, build := "nuxt-direct", "build"
	env := append(os.Environ(), "E2E_API_PORT="+strings.TrimPrefix(root, "http://127.0.0.1:"), "E2E_SSL_KEY="+key, "E2E_SSL_CERT="+cert, "E2E_APP_MODE="+mode, "NUXT_TELEMETRY_DISABLED=1")
	if mode == "bff" {
		app = "nuxt-bff"
		env = append(env, "LUKK_API_ROOT="+root, "E2E_FAULT_FILE="+filepath.Join(dir, "fault.json"), "NUXT_LUKK_BASE_URL=http://127.0.0.1:8010/auth", "NUXT_LUKK_API_TARGET=http://127.0.0.1:8010", "E2E_PORT=3100")
	} else {
		env = append(env, "E2E_PORT=8443", "LUKK_API_ROOT=https://localhost:8443")
		if mode == "ssg" {
			build = "generate"
			env = append(env, "E2E_LUKK_BASE_URL=")
		} else {
			env = append(env, "E2E_LUKK_BASE_URL=https://localhost:8443/auth")
		}
	}
	testArgs := []string{"exec", "playwright", "test", "--output", filepath.Join(dir, "results"), "--reporter=list"}
	if os.Getenv("LUKK_CHROMIUM") != "" {
		wrapper := filepath.Join(dir, "playwright.config.ts")
		const config = `const cwd = process.cwd()
const base = require(cwd + '/playwright.config.ts').default
export default {
  ...base, testDir: cwd + '/e2e',
  webServer: { ...base.webServer, cwd },
  use: { ...base.use, launchOptions: { executablePath: process.env.LUKK_CHROMIUM } }
}
`
		if err := os.WriteFile(wrapper, []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
		testArgs = append(testArgs, "--config", wrapper)
	}
	for _, args := range [][]string{{build}, testArgs} {
		cmd := exec.CommandContext(t.Context(), "pnpm", args...)
		cmd.Dir = "../lukk-js/conformance/apps/" + app
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		if len(args) > 1 {
			t.Log(string(out))
		}
	}
}
