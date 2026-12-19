//go:build integration

package lukk

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/web"
)

func TestResponseContracts(t *testing.T) {
	var f *fixture
	var calls []string
	var link string
	pairResponse := func(kind string, p TokenPair) *web.Response {
		calls = append(calls, kind)
		if p.RefreshToken == "" || p.AccessToken == "" {
			t.Error("missing body tokens")
		}
		// A custom response may query the committed session using a separate transaction.
		if user, err := f.ClaimSession(t.Context(), p.AccessToken); err != nil || user == nil {
			t.Error("uncommitted session", err)
		}
		return web.JSON(object{"at": p.AccessToken, "rt": p.RefreshToken})
	}
	f = setup(t, func(c *Config) {
		c.EmailVerification, c.TwoFactor = true, true
		c.AuthURL, c.URLKey = c.Issuer+"/auth", secret()
		c.Notify = func(_ context.Context, _, _, value string) error { link = value; return nil }
		c.Responses = Responses{
			Register: func(_ *web.Request, in LoginResult) *web.Response {
				if !in.Registered || in.RequiresVerification || in.Pair == nil {
					t.Fatal("wrong register result")
				}
				return pairResponse("register", *in.Pair)
			},
			EmailVerification: func(*web.Request) *web.Response {
				calls = append(calls, "verify")
				return web.JSON(object{"confirmed": true})
			},
			Login:   func(_ *web.Request, p TokenPair) *web.Response { return pairResponse("login", p) },
			Refresh: func(_ *web.Request, p TokenPair) *web.Response { return pairResponse("refresh", p) },
			TwoFactorChallenge: func(_ *web.Request, value string) *web.Response {
				calls = append(calls, "challenge")
				return web.JSON(object{"pending": value})
			},
			Logout: func(_ *web.Request, clear bool) *web.Response {
				if clear {
					t.Error("clear in body mode")
				}
				calls = append(calls, "logout")
				return web.JSON(object{"ended": true})
			},
		}
		c.Hooks.ResponseUsing = func(_ *web.Request, op string, res *web.Response) *web.Response {
			return res.WithHeader("X-Lukk-Operation", op)
		}
	})
	ctx := t.Context()
	token := f.call(t, 200, "POST", "/auth/register", creds(), "", "")["at"].(string)
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	f.call(t, 403, "GET", u.Path, nil, "", "")
	if f.call(t, 200, "GET", u.RequestURI(), nil, "", "")["confirmed"] != true {
		t.Fatal("missing verification response")
	}
	f.call(t, 422, "POST", "/auth/login", object{}, "", "")
	login := f.call(t, 200, "POST", "/auth/login", creds(), "", "")
	if login["access_token"] != nil {
		t.Fatal("default body escaped")
	}
	f.call(t, 401, "POST", "/auth/refresh", object{"refresh_token": "invalid"}, "", "")
	refreshed := f.call(t, 200, "POST", "/auth/refresh", object{"refresh_token": login["rt"]}, "", "")
	if refreshed["rt"] == login["rt"] {
		t.Fatal("refresh did not rotate")
	}
	f.call(t, 200, "POST", "/auth/logout", object{"refresh_token": refreshed["rt"]}, "", "")
	factor, err := f.EnableTwoFactor(ctx, "1")
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse(factor.URI)
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(uri.Query().Get("secret"), f.nowAt)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.ConfirmTwoFactor(ctx, "1", "caller", code); err != nil {
		t.Fatal(err)
	}
	pending := f.call(t, 200, "POST", "/auth/login", creds(), "", "")
	done := f.send("POST", "/auth/two-factor-challenge", object{"challenge_token": pending["pending"], "recovery_code": factor.RecoveryCodes[0]}, "", "")
	if done.Code != 200 || done.Header().Get("Cache-Control") != "no-store, private" || done.Header().Get("Pragma") != "no-cache" || done.Header().Get("X-Lukk-Operation") != "challenge" {
		t.Fatal("challenge response", done.Code)
	}
	f.call(t, 200, "DELETE", "/auth/sessions", nil, token, "")
	if !slices.Equal(calls, []string{"register", "verify", "login", "refresh", "logout", "challenge", "login", "logout"}) {
		t.Fatal(calls)
	}
}

func TestRegisterResponseWithoutSession(t *testing.T) {
	f := setup(t, func(c *Config) {
		c.BlockUnverified, c.EmailVerification = true, true
		c.AuthURL, c.URLKey = c.Issuer+"/auth", secret()
		c.Notify = func(context.Context, string, string, string) error { return nil }
		c.Responses.Register = func(_ *web.Request, result LoginResult) *web.Response {
			if result.Pair != nil || !result.RequiresVerification || !result.Registered {
				t.Error("invalid register-only result")
			}
			return web.JSON(object{"check_inbox": true}).WithStatus(202)
		}
	})
	if f.call(t, 202, "POST", "/auth/register", creds(), "", "")["check_inbox"] != true {
		t.Fatal("register response ignored")
	}
}

func TestGuardCookieTransport(t *testing.T) {
	primary := testConfig()
	primary.CookieMode = true
	primary.Guard = "members"
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	cfg.Session.Domain = ".example.com"
	cfg.Session.Secure = config.SecureAlways
	extra := []Config{
		{Guard: "staff", Path: "staff/auth", Audience: "staff", PasswordCost: 4},
		{Guard: "local", Path: "local/auth", Audience: "local", CookieSecure: new(false), CookieName: "__Secure-session", PasswordCost: 4},
		{Guard: "api", Path: "api/auth", Audience: "body", BodyMode: true, PasswordCost: 4},
	}
	client := laraveltest.New(t, laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: primary, Guards: extra}}}, laraveltest.RefreshDatabase)
	client.PostJSON("/auth/register", creds()).AssertOK()
	for _, tc := range []struct {
		prefix, name string
		secure       bool
	}{{"", "__Host-refresh", true}, {"/staff", "__Host-refresh-staff", true}, {"/local", "session-local", false}} {
		root := tc.prefix + "/auth/"
		response := client.PostJSON(root+"login", creds()).AssertOK().AssertCookiePresent(tc.name)
		cookie := response.Cookie(tc.name)
		if cookie.Domain != "" || cookie.Secure != tc.secure || cookie.Path != "/" || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || strings.Contains(response.Body, "refresh_token") {
			t.Error("incorrect refresh transport", tc.name)
		}
		rotated := client.WithCookie(cookie.Name, cookie.Value).PostJSON(root+"refresh", object{}).AssertOK().Cookie(tc.name)
		if rotated == nil || rotated.Value == cookie.Value || !rotated.Expires.Equal(cookie.Expires) {
			t.Fatal("incorrect rotation", tc.name)
		}
		client.WithCookie(rotated.Name, rotated.Value).PostJSON(root+"logout", object{}).AssertNoContent().AssertCookieExpired(tc.name)
	}
	body := client.PostJSON("/api/auth/login", creds()).AssertOK()
	if body.Header.Get("Set-Cookie") != "" || body.JSON[TokenPair]().RefreshToken == "" {
		t.Fatal("body mode override ignored")
	}
}

func TestCustomCookieResponse(t *testing.T) {
	var clears []bool
	f := setup(t, func(c *Config) {
		c.CookieMode = true
		c.Responses.Register = func(_ *web.Request, in LoginResult) *web.Response {
			if in.Pair.RefreshToken != "" {
				t.Error("cookie credential exposed to body renderer")
			}
			return web.JSON(in.Pair)
		}
		c.Responses.Logout = func(_ *web.Request, clear bool) *web.Response {
			clears = append(clears, clear)
			return web.NoContent()
		}
		c.Hooks.ResponseUsing = func(_ *web.Request, _ string, _ *web.Response) *web.Response { return web.JSON(object{"ok": true}) }
	})
	res := f.send("POST", "/auth/register", creds(), "", "")
	cookies := res.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Value == "" {
		t.Fatal("response replacement lost refresh cookie")
	}
	for _, media := range []string{"text/plain", "application/json"} {
		r := httptest.NewRequest("POST", "/auth/logout", strings.NewReader("{}"))
		r.Header.Set("Content-Type", media)
		r.AddCookie(cookies[0])
		w := httptest.NewRecorder()
		f.h.ServeHTTP(w, r)
		if w.Code != 200 || (w.Header().Get("Set-Cookie") != "") != (media == "application/json") {
			t.Fatal("logout cookie policy", media)
		}
	}
	if !slices.Equal(clears, []bool{false, true}) {
		t.Fatal("logout renderer received wrong clearing decision")
	}
	q := request{Server: f.Server}
	for _, offset := range []int64{-1, 0, 1, 3600} {
		if !q.cookie("secret", f.nowAt.Unix()+offset).Expires.Equal(f.nowAt.Add(time.Duration(max(1, offset)) * time.Second)) {
			t.Fatal("family expiry", offset)
		}
	}
	f.cfg.RefreshTTL = 59
	if !q.cookie("secret", 0).Expires.IsZero() {
		t.Fatal("sub-minute fallback must be a session cookie")
	}
	f.cfg.RefreshTTL = 3601
	if !q.cookie("secret", 0).Expires.Equal(f.nowAt.Add(time.Hour)) {
		t.Fatal("fallback must use whole minutes")
	}
}

func TestCookieRendererStatus(t *testing.T) {
	f := setup(t, func(c *Config) {
		c.CookieMode = true
		c.Responses.Register = func(*web.Request, LoginResult) *web.Response { return &web.Response{} }
		c.Hooks.ResponseUsing = func(_ *web.Request, op string, res *web.Response) *web.Response {
			if op == "login" || op == "logout" {
				return &web.Response{Status: http.StatusServiceUnavailable}
			}
			return res.WithHeader("X-Rendered", "true")
		}
	})
	res := f.send("POST", "/auth/register", creds(), "", "")
	cookies := res.Result().Cookies()
	if res.Code != 200 || len(cookies) != 1 || cookies[0].Value == "" || res.Header().Get("X-Rendered") != "true" {
		t.Fatal("zero-valued response must be a successful response")
	}
	res = f.send("POST", "/auth/login", creds(), "", "")
	if res.Code != 503 || res.Header().Get("Set-Cookie") != "" {
		t.Fatal("error renderer returned a live refresh cookie")
	}
	res = f.sendWithCookie("POST", "/auth/logout", object{}, "", "", cookies[0])
	if res.Code != 503 || len(res.Result().Cookies()) != 1 || res.Result().Cookies()[0].MaxAge >= 0 {
		t.Fatal("committed logout must clear the cookie")
	}
}

func TestResponseStatusBoundaries(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		op                    string
		status                int
		hook, cookie, private bool
	}{
		{"login", 0, true, true, false},
		{"login", 199, false, false, false},
		{"login", 200, true, true, true},
		{"login", 299, true, true, true},
		{"login", 300, false, true, false},
		{"login", 302, false, true, false},
		{"email", 302, true, true, false},
		{"email", 400, false, false, false},
		{"login", 399, false, true, false},
		{"login", 400, false, false, false},
		{"", 200, false, true, true},
	} {
		called := false
		q := request{Server: &Server{}, r: &web.Request{Request: httptest.NewRequest("GET", "/", nil)}, refreshCookie: &http.Cookie{Name: "refresh", Value: "new"}}
		q.cfg.Hooks.ResponseUsing = func(_ *web.Request, _ string, res *web.Response) *web.Response { called = true; return res }
		res := q.finishResponse(tc.op, &web.Response{Status: tc.status})
		if called != tc.hook || (res.Header.Get("Set-Cookie") != "") != tc.cookie || (res.Header.Get("Pragma") == "no-cache") != tc.private {
			t.Errorf("%s %d: hook %t, headers %v", tc.op, tc.status, called, res.Header)
		}
	}
}

func TestVerificationOwnsItsTransaction(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	incoming := httptest.NewRequest(http.MethodGet, "/auth/email/verify/1/hash", nil)
	q := request{Server: f.Server, r: &web.Request{Request: incoming}, now: f.now().Unix()}
	res, err := q.dispatch(public, false, "email", func(q *request) (*web.Response, error) {
		if q.tx != nil {
			t.Error("dispatcher already holds the writer during verification")
		}
		return web.NoContent(), nil
	})
	if err != nil || res == nil || res.Status != http.StatusNoContent {
		t.Fatal(res, err)
	}
}
