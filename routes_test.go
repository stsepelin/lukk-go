//go:build integration

package lukk

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

type fixture struct {
	*Server
	h     http.Handler
	nowAt time.Time
}

func setup(t *testing.T, conf func(*Config)) *fixture {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "auth.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err = Migrate(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Issuer: "https://test.example", Audience: "lukk", SigningKey: []byte(secret()), EncryptionKey: []byte(secret()[:32]), Registration: true, PasswordCost: 4}
	if conf != nil {
		conf(&cfg)
	}
	s, err := New(db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return serveFixture(t, s)
}
func serveFixture(t *testing.T, s *Server) *fixture {
	t.Helper()
	router := routing.New()
	s.Routes(router.Prefix("/auth"))
	router.Get("/user", s.User())
	handler, err := router.Handler()
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{s, &web.Kernel{Handler: handler, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, time.Now().Truncate(time.Second)}
	s.now = func() time.Time { return f.nowAt }
	return f
}

func (f *fixture) send(method, path string, data object, access, confirmation string) *httptest.ResponseRecorder {
	return f.sendWithCookie(method, path, data, access, confirmation, nil)
}

func (f *fixture) sendWithCookie(method, path string, data object, access, confirmation string, cookie *http.Cookie) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if data != nil {
		if err := json.NewEncoder(&buf).Encode(data); err != nil {
			panic(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	if access != "" {
		req.Header.Set("Authorization", "Bearer "+access)
	}
	if confirmation != "" {
		req.Header.Set("X-Lukk-Confirmation", confirmation)
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	return rec
}

func (f *fixture) call(t *testing.T, status int, method, path string, data object, access, proof string) object {
	t.Helper()
	rec := f.send(method, path, data, access, proof)
	if rec.Code != status {
		t.Fatalf("%s %s: got %d, want %d", method, strings.Split(path, "?")[0], rec.Code, status)
	}
	var result object
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
	}
	return result
}

func creds() object {
	return object{"name": "User", "email": "user@example.com", "password": "password", "password_confirmation": "password"}
}
func (f *fixture) register(t *testing.T) (string, string) {
	t.Helper()
	res := f.call(t, 200, "POST", "/auth/register", creds(), "", "")
	return res["access_token"].(string), res["refresh_token"].(string)
}

func TestConcurrentRefreshAndReplay(t *testing.T) {
	t.Parallel()
	events := make(chan string, 1)
	f := setup(t, func(c *Config) { c.OnReuse = func(fid string) { events <- fid } })
	checkConcurrentRefresh(t, f, events)
}
func checkConcurrentRefresh(t *testing.T, f *fixture, events chan string) {
	t.Helper()
	original, token := f.register(t)
	var count int
	if err := f.row(t.Context(), "SELECT count(*) FROM lukk_tokens WHERE digest=?", digest(token)).Scan(&count); err != nil || count != 1 {
		t.Fatal("missing hashed secret", err)
	}
	results := make(chan *httptest.ResponseRecorder, 8)
	var wg sync.WaitGroup
	for range cap(results) {
		wg.Go(func() { results <- f.send("POST", "/auth/refresh", object{"refresh_token": token}, "", "") })
	}
	wg.Wait()
	close(results)
	siblings := map[string]string{}
	for res := range results {
		if res.Code != 200 || res.Header().Get("Cache-Control") != "no-store, private" || res.Header().Get("Pragma") != "no-cache" {
			t.Fatalf("rotation status %d", res.Code)
		}
		var pair TokenPair
		if err := json.Unmarshal(res.Body.Bytes(), &pair); err != nil {
			t.Fatal(err)
		}
		siblings[pair.RefreshToken] = pair.AccessToken
	}
	if len(siblings) != cap(results) {
		t.Fatal("siblings shared a token")
	}
	signedIn := f.nowAt.Unix()
	f.nowAt = f.nowAt.Add(30 * time.Second)
	f.call(t, 200, "POST", "/auth/refresh", object{"refresh_token": token}, "", "")
	data, err := f.ExportAccount(t.Context(), f.verify(original).Subject)
	if err != nil {
		t.Fatal(err)
	}
	history := data["sessions"].([]object)
	if len(history) != cap(results)+2 {
		t.Fatalf("got %d token records", len(history))
	}
	familyID := f.verify(original).Family
	for i, entry := range history {
		created := signedIn
		if i == len(history)-1 {
			created = f.nowAt.Unix()
		}
		if entry["session"] != familyID || entry["authenticated_at"] != iso(&signedIn) || (entry["last_rotated_at"] != nil) != (i == 0) || entry["created_at"] != iso(&created) {
			t.Errorf("wrong session metadata for rotation %d", i)
		}
	}
	f.nowAt = f.nowAt.Add(time.Second)
	f.call(t, 401, "POST", "/auth/refresh", object{"refresh_token": token}, "", "")
	select {
	case fid := <-events:
		if fid != f.verify(original).Family {
			t.Fatal("wrong family")
		}
	default:
		t.Fatal("no reuse notification")
	}
	for refresh, access := range siblings {
		f.call(t, 401, "GET", "/user", nil, access, "")
		f.call(t, 401, "POST", "/auth/refresh", object{"refresh_token": refresh}, "", "")
	}
}

func TestSessionBoundConfirmationAndClaim(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { c.ClaimSeconds = 10; c.AccessTTL = 30; c.ConfirmationTTL = 65 })
	a, refresh := f.register(t)
	b, err := f.StartSession(t.Context(), 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	proof := f.call(t, 200, "POST", "/auth/confirm-password", creds(), a, "")["confirmation_token"].(string)
	res := f.call(t, 423, "GET", "/auth/account/export", nil, b.AccessToken, proof)
	if res["reason"] != "confirmation_session_mismatch" {
		t.Fatal("missing mismatch reason")
	}
	stale, err := f.StartSession(t.Context(), 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.nowAt = f.nowAt.Add(61 * time.Second)
	f.call(t, 401, "POST", "/auth/session/claim", nil, stale.AccessToken, "")
	f.call(t, 401, "POST", "/auth/refresh", object{"refresh_token": stale.RefreshToken}, "", "")
	next := f.call(t, 200, "POST", "/auth/refresh", object{"refresh_token": refresh}, "", "")["access_token"].(string)
	f.call(t, 200, "GET", "/auth/account/export", nil, next, proof)
	f.nowAt = f.nowAt.Add(9 * time.Second)
	f.call(t, 423, "DELETE", "/auth/account", nil, next, proof)
}

func TestCookieGrantAndLogout(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { c.CookieMode = true })
	reg := f.send("POST", "/auth/register", creds(), "", "")
	if reg.Code != 200 || bytes.Contains(reg.Body.Bytes(), []byte("refresh_token")) {
		t.Fatal("unexpected cookie-mode response", reg.Code)
	}
	c := reg.Result().Cookies()[0]
	if c.Name != "__Host-refresh" || c.Domain != "" || c.Path != "/" || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Fatal("unsafe cookie attributes")
	}
	post := func(path, media string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/auth/"+path, strings.NewReader("{}"))
		r.Header.Set("Content-Type", media)
		r.Header.Set("Sec-Fetch-Site", "same-site")
		r.AddCookie(c)
		w := httptest.NewRecorder()
		f.h.ServeHTTP(w, r)
		return w
	}
	if res := post("logout", "text/plain"); res.Code != 204 || len(res.Result().Cookies()) != 0 {
		t.Fatal("form cleared cookie")
	}
	if res := post("refresh", "text/plain; x=/json"); res.Code != 415 {
		t.Fatal("accepted a simple request")
	}
	next := post("refresh", "application/json")
	if next.Code != 200 || !next.Result().Cookies()[0].Expires.Equal(c.Expires) {
		t.Fatal("rotation changed absolute expiry")
	}
	if res := post("logout", "application/json"); res.Code != 204 || res.Result().Cookies()[0].MaxAge != -1 {
		t.Fatal("cookie not cleared")
	}
	if res := post("refresh", "application/json"); res.Code != 401 {
		t.Fatal("logout did not revoke session")
	}
}

func TestPasswordChangeAndReset(t *testing.T) {
	t.Parallel()
	var link string
	f := setup(t, func(c *Config) {
		c.PasswordReset = true
		c.ResetURL = "https://test.example/reset"
		c.Notify = func(_ context.Context, _, _, value string) error { link = value; return nil }
	})
	a, _ := f.register(t)
	b, err := f.StartSession(t.Context(), 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	requestLink := func() string {
		f.call(t, 200, "POST", "/auth/forgot-password", creds(), "", "")
		u, err := url.Parse(link)
		if err != nil || u.Query().Get("token") == "" {
			t.Fatal("missing reset token")
		}
		return u.Query().Get("token")
	}
	data := creds()
	data["token"] = requestLink()
	f.call(t, 200, "POST", "/auth/password", object{"current_password": "password", "password": "new-password", "password_confirmation": "new-password"}, a, "")
	f.call(t, 200, "GET", "/user", nil, a, "")
	f.call(t, 401, "GET", "/user", nil, b.AccessToken, "")
	f.call(t, 422, "POST", "/auth/reset-password", data, "", "")
	data["token"] = requestLink()
	f.call(t, 200, "POST", "/auth/reset-password", data, "", "")
	f.call(t, 422, "POST", "/auth/reset-password", data, "", "")
	f.call(t, 401, "GET", "/user", nil, a, "")
	f.call(t, 200, "POST", "/auth/login", creds(), "", "")
}

func TestTwoFactorReplayAndRecovery(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { c.TwoFactor = true; c.LockoutAttempts = 1 })
	access, _ := f.register(t)
	proof := f.call(t, 200, "POST", "/auth/confirm-password", creds(), access, "")["confirmation_token"].(string)
	setup := f.call(t, 200, "POST", "/auth/two-factor", nil, access, proof)
	uri, err := url.Parse(setup["otpauth_uri"].(string))
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(uri.Query().Get("secret"), f.nowAt)
	if err != nil {
		t.Fatal(err)
	}
	f.call(t, 204, "POST", "/auth/two-factor/confirm", object{"code": code}, access, proof)
	challenge := func() string {
		return f.call(t, 200, "POST", "/auth/login", creds(), "", "")["challenge_token"].(string)
	}
	ch := challenge()
	f.call(t, 422, "POST", "/auth/two-factor-challenge", object{"challenge_token": ch, "code": code}, "", "")
	recovery := setup["recovery_codes"].([]any)[0]
	data := object{"challenge_token": ch, "recovery_code": recovery}
	// Let the enrollment throttle window end. Both factors are valid
	// independently, but submitting both must spend neither.
	f.nowAt = f.nowAt.Add(61 * time.Second)
	nextCode, err := totp.GenerateCode(uri.Query().Get("secret"), f.nowAt)
	if err != nil {
		t.Fatal(err)
	}
	f.call(t, 422, "POST", "/auth/two-factor-challenge", object{"challenge_token": ch, "code": nextCode, "recovery_code": recovery}, "", "")
	f.call(t, 200, "POST", "/auth/two-factor-challenge", data, "", "")
	f.call(t, 422, "POST", "/auth/two-factor-challenge", object{"challenge_token": ch, "code": nextCode}, "", "")
	data["challenge_token"] = challenge()
	f.call(t, 422, "POST", "/auth/two-factor-challenge", data, "", "")
	f.call(t, 200, "POST", "/auth/two-factor-challenge", object{"challenge_token": data["challenge_token"], "code": nextCode}, "", "")
	result := f.call(t, 200, "GET", "/auth/two-factor/recovery-codes", nil, access, "")
	if result["remaining"] != float64(7) {
		t.Fatal("wrong recovery count")
	}
}

func TestLoginThrottle(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	for i := range 5 {
		if res := f.send("POST", "/auth/login", creds(), "", ""); res.Code != 422 {
			t.Fatalf("attempt %d gave %d", i, res.Code)
		}
	}
	res := f.send("POST", "/auth/login", creds(), "", "")
	if res.Code != 429 || res.Header().Get("Retry-After") != strconv.Itoa(60) {
		t.Fatal("missing throttle")
	}
}

func TestUsernameRegistration(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { c.Identifier = "username" })
	input := creds()
	delete(input, "email")
	input["username"] = "Member"
	input["password"] = "Ｐassword"
	input["password_confirmation"] = input["password"]
	f.call(t, 200, "POST", "/auth/register", input, "", "")
	f.call(t, 422, "POST", "/auth/register", input, "", "")
	f.call(t, 200, "POST", "/auth/login", object{"username": "Member", "password": "Password"}, "", "")
	f.call(t, 422, "POST", "/auth/login", object{"username": "member", "password": "Password"}, "", "")
	f.call(t, 422, "POST", "/auth/login", object{"email": "member", "password": "Password"}, "", "")
}

func TestEmailVerification(t *testing.T) {
	t.Parallel()
	var link string
	f := setup(t, func(c *Config) {
		c.EmailVerification = true
		c.BlockUnverified = true
		c.AuthURL = c.Issuer + "/auth"
		c.URLKey = secret()
		c.Notify = func(_ context.Context, _, _, value string) error { link = value; return nil }
	})
	res := f.call(t, 201, "POST", "/auth/register", creds(), "", "")
	if res["requires_verification"] != true || res["access_token"] != nil {
		t.Fatal("unverified account got a session")
	}
	f.call(t, 403, "POST", "/auth/login", creds(), "", "")
	u, err := url.Parse(link)
	if err != nil || u.Query().Get("signature") == "" {
		t.Fatal("missing verification link")
	}
	f.call(t, 403, "GET", u.RequestURI()+"&extra=1", nil, "", "")
	f.call(t, 204, "GET", u.RequestURI(), nil, "", "")
	f.call(t, 200, "POST", "/auth/login", creds(), "", "")
	f.nowAt = f.nowAt.Add(61 * time.Minute)
	f.call(t, 403, "GET", u.RequestURI(), nil, "", "")
}

func TestDerivedAndPinnedGrants(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { c.Abilities = true })
	_, refresh := f.register(t)
	pinned, err := f.StartSession(t.Context(), 1, []string{})
	if err != nil {
		t.Fatal(err)
	}
	if err = f.SetAbilities(t.Context(), 1, []string{"orders.read"}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, refresh, scope string
		pinned               bool
	}{
		{"derived", refresh, "orders.read", false}, {"pinned empty", pinned.RefreshToken, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			access := f.call(t, 200, "POST", "/auth/refresh", object{"refresh_token": tc.refresh}, "", "")["access_token"].(string)
			c := f.verify(access)
			if c == nil || c.Scope != tc.scope || c.Pinned != tc.pinned {
				t.Fatal("grant changed incorrectly across refresh")
			}
			if tc.pinned {
				f.call(t, 403, "POST", "/auth/confirm-password", creds(), access, "")
			}
		})
	}
}

func TestBodyOnlyRefreshAndExpiry(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { c.AccessTTL = 10; c.RefreshTTL = 60 })
	a, refresh := f.register(t)
	f.call(t, 401, "POST", "/auth/refresh?refresh_token="+refresh, nil, "", "")
	f.nowAt = f.nowAt.Add(20 * time.Second)
	f.call(t, 401, "GET", "/user", nil, a, "")
	req := httptest.NewRequest("POST", "/auth/refresh", strings.NewReader("refresh_token="+refresh))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, req)
	var pair TokenPair
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &pair) != nil || pair.RefreshToken == "" {
		t.Fatal("form grant failed", w.Code)
	}
	f.nowAt = f.nowAt.Add(41 * time.Second)
	f.call(t, 401, "POST", "/auth/refresh", object{"refresh_token": pair.RefreshToken}, "", "")
}

func TestDisabledFeatureRoutes(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { c.Registration = false })
	for _, path := range []string{"register", "two-factor", "passkeys/login-options", "email/verification-notification", "reset-password"} {
		t.Run(path, func(t *testing.T) {
			if res := f.send("POST", "/auth/"+path, nil, "", ""); res.Code != 404 {
				t.Errorf("status %d", res.Code)
			}
		})
	}
}

func TestLegacyVerificationLink(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) {
		c.EmailVerification, c.BlockUnverified = true, true
		c.URLKey, c.AuthURL = secret(), c.Issuer+"/auth"
		c.Notify = func(context.Context, string, string, string) error { return nil }
	})
	f.call(t, 201, "POST", "/auth/register", creds(), "", "")
	link, err := f.links.TemporarySignedURL("/auth/email/verify/1/"+emailHash("user@example.com"), time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	uri := strings.TrimPrefix(link, f.cfg.Issuer)
	// Unauthenticated tampering must not exhaust the signed request limit.
	for range 7 {
		f.call(t, 403, "GET", uri+"&x=1", nil, "", "")
	}
	f.call(t, 204, "GET", uri, nil, "", "")
	f.call(t, 200, "POST", "/auth/login", creds(), "", "")
	f.nowAt = f.nowAt.Add(61 * time.Second)
	f.call(t, 403, "GET", uri, nil, "", "")
}
