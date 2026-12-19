//go:build integration

package lukk

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"go.laravel.com/web"
)

func TestCallerBuckets(t *testing.T) {
	for ip, want := range map[string]string{
		"": "unknown", "127.0.0.1": "127.0.0.1", "::ffff:192.0.2.1": "192.0.2.1", "64:ff9b::c000:201": "192.0.2.1", "2001:db8:0:1:abcd::1": "2001:db8:0:1::/64", "unknown": "unknown",
	} {
		if got := callerAddress(ip, 64); got != want {
			t.Errorf("%s produced %s, expected %s", ip, got, want)
		}
	}
	if got := callerAddress("2001:db8:dead::1", 1); got != "2001:db8::/32" {
		t.Errorf("prefix floor: %s", got)
	}
}

func TestLoginLimitAndIdentifierLock(t *testing.T) {
	caller := "caller1"
	checks := 0
	f := setup(t, func(c *Config) {
		c.LoginTimebox = time.Millisecond
		c.Hooks.RateLimitKeyUsing = func(*web.Request) string { return caller }
		c.Hooks.AuthenticateUsing = func(context.Context, string, string) (int64, error) { checks++; return 0, nil }
		c.Limits = map[string]RateLimit{"login": {Attempts: 1, DecaySeconds: 7}, "account": {Attempts: 2}}
	})
	f.call(t, 422, "POST", "/auth/login", creds(), "", "")
	input := creds()
	input["email"] = "Ｕsér@example.com"
	f.call(t, 429, "POST", "/auth/login", input, "", "")
	caller = "caller2"
	f.call(t, 422, "POST", "/auth/login", input, "", "")
	caller = "caller3"
	limited := f.send("POST", "/auth/login", creds(), "", "")
	if limited.Code != 429 || limited.Header().Get("Retry-After") != "7" || checks != 2 {
		t.Fatalf("expected account throttle before authentication: %d %d", limited.Code, checks)
	}
	f.nowAt = f.nowAt.Add(7 * time.Second)
	f.call(t, 422, "POST", "/auth/login", creds(), "", "")
	g := setup(t, func(c *Config) { c.LoginTimebox = time.Millisecond; c.LockoutAttempts = 1 })
	g.call(t, 422, "POST", "/auth/login", input, "", "")
	g.call(t, 423, "POST", "/auth/login", creds(), "", "")
	if err := g.Release(t.Context(), "user@example.com", "login"); err != nil {
		t.Fatal(err)
	}
	g.call(t, 422, "POST", "/auth/login", input, "", "")
}

func TestSubjectBudgets(t *testing.T) {
	caller := "first"
	f := setup(t, func(c *Config) {
		c.Hooks.RateLimitKeyUsing = func(*web.Request) string { return caller }
		c.LoginTimebox = time.Millisecond
		c.Limits = map[string]RateLimit{"confirm": {Attempts: 1}, "refresh": {Attempts: 1}, "account": {Attempts: 2}}
	})
	a, _ := f.register(t)
	user := creds()
	user["email"] = "second@example.com"
	b := f.call(t, 200, "POST", "/auth/register", user, "", "")["access_token"].(string)
	for _, token := range []string{a, b} {
		f.call(t, 204, "POST", "/auth/session/claim", nil, token, "")
	}
	f.call(t, 200, "POST", "/auth/confirm-password", creds(), a, "")
	f.call(t, 429, "POST", "/auth/confirm-password", creds(), b, "")
	caller = "second"
	f.call(t, 429, "POST", "/auth/session/claim", nil, a, "")
	f.call(t, 429, "POST", "/auth/confirm-password", creds(), a, "")
	bad := creds()
	bad["password"] = "wrong"
	f.call(t, 422, "POST", "/auth/login", bad, "", "")
	f.call(t, 200, "POST", "/auth/login", creds(), "", "")
	caller = "third"
	f.call(t, 422, "POST", "/auth/login", bad, "", "")
	f.call(t, 429, "POST", "/auth/login", creds(), "", "")
}

func newPair(t *testing.T, f *fixture) TokenPair {
	t.Helper()
	p, err := f.StartSession(t.Context(), 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
func TestLogoutBudget(t *testing.T) {
	f := setup(t, func(c *Config) { c.Limits = map[string]RateLimit{"refresh": {Attempts: 1, DecaySeconds: 7}} })
	a, refresh := f.register(t)
	logout := func(status int, access, token string) {
		t.Helper()
		f.call(t, status, "POST", "/auth/logout", object{"refresh_token": token}, access, "")
	}
	for range 3 {
		logout(204, "", newPair(t, f).RefreshToken)
	}
	logout(204, "", "missing")
	logout(429, "", refresh)
	f.call(t, 200, "GET", "/user", nil, a, "")
	b := newPair(t, f)
	if err := f.RevokeAccess(t.Context(), b.AccessToken); err != nil {
		t.Fatal(err)
	}
	logout(429, b.AccessToken, refresh)
	logout(204, a, b.RefreshToken)
	logout(429, a, "missing")
	f.nowAt = f.nowAt.Add(7 * time.Second)
	logout(204, "", refresh)
	logout(429, "", "missing")
}

func TestLogoutCoIssuer(t *testing.T) {
	f := setup(t, func(c *Config) { c.Limits = map[string]RateLimit{"refresh": {Attempts: 1}} })
	a, _ := f.register(t)
	claims := jwt.MapClaims{"sub": "1", "iss": f.cfg.Issuer, "aud": f.cfg.Audience, "exp": f.nowAt.Unix() + 60, "jti": "external"}
	sign := func() string {
		tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
		tok.Header["typ"] = "at+jwt"
		raw, err := tok.SignedString(f.cfg.SigningKey)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	miss := object{"refresh_token": "missing"}
	f.call(t, 204, "POST", "/auth/logout", miss, "", "")
	external := sign()
	f.call(t, 200, "GET", "/user", nil, external, "")
	f.call(t, 204, "POST", "/auth/logout", miss, external, "")
	f.call(t, 401, "GET", "/user", nil, external, "")
	f.call(t, 429, "POST", "/auth/logout", miss, external, "")
	f.call(t, 200, "GET", "/user", nil, a, "")
	delete(claims, "jti")
	claims["fid"] = f.verify(a).Family
	f.call(t, 204, "POST", "/auth/logout", miss, sign(), "")
	f.call(t, 401, "GET", "/user", nil, a, "")
}

func TestLogoutReuse(t *testing.T) {
	var seen []Event
	var callbacks []string
	f := setup(t, func(c *Config) {
		c.Grace = 5
		c.Hooks.OnEvent = func(_ context.Context, e Event) {
			if e.Kind == RefreshTokenReused {
				seen = append(seen, e)
			}
		}
		c.OnReuse = func(fid string) { callbacks = append(callbacks, fid) }
	})
	f.register(t)
	for _, delay := range []time.Duration{5, 6} {
		pair := newPair(t, f)
		body := object{"refresh_token": pair.RefreshToken}
		f.call(t, 200, "POST", "/auth/refresh", body, "", "")
		f.nowAt = f.nowAt.Add(delay * time.Second)
		for range 2 {
			f.call(t, 204, "POST", "/auth/logout", body, "", "")
		}
		if delay == 5 && len(seen) != 0 {
			t.Fatal("reported reuse inside grace period")
		}
		if delay == 6 && (len(seen) != 1 || len(callbacks) != 1 || seen[0].FamilyID != f.verify(pair.AccessToken).Family || seen[0].Reason != "reuse" || callbacks[0] != seen[0].FamilyID) {
			t.Fatal("incorrect reuse events")
		}
	}
}

func TestLogoutCookieDeduplication(t *testing.T) {
	f := setup(t, func(c *Config) { c.CookieMode = true; c.Limits = map[string]RateLimit{"refresh": {Attempts: 2}} })
	f.call(t, 200, "POST", "/auth/register", creds(), "", "")
	logout := func(body, cookie string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/auth/logout", strings.NewReader(`{"refresh_token":"`+body+`"}`))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: f.cfg.CookieName, Value: cookie})
		rec := httptest.NewRecorder()
		f.h.ServeHTTP(rec, r)
		return rec
	}
	a, b := newPair(t, f), newPair(t, f)
	if r := logout(a.RefreshToken, b.RefreshToken); r.Code != 204 || r.Header().Get("Set-Cookie") == "" {
		t.Fatal("cookie was not cleared")
	}
	for _, p := range []TokenPair{a, b} {
		f.call(t, 401, "GET", "/user", nil, p.AccessToken, "")
	}
	for range 2 {
		if r := logout("miss", "miss"); r.Code != 204 {
			t.Fatal("duplicate token charged twice")
		}
	}
	if r := logout("miss", "miss"); r.Code != 429 || r.Header().Get("Set-Cookie") != "" {
		t.Fatal("throttled logout cleared cookie")
	}
}

func TestCrossedLogout(t *testing.T) {
	f := setup(t, nil)
	f.register(t)
	checkCrossedLogout(t, f)
}
func checkCrossedLogout(t *testing.T, f *fixture) {
	t.Helper()
	a, b := newPair(t, f), newPair(t, f)
	start := make(chan struct{})
	result := make(chan int, 2)
	for _, pair := range []TokenPair{{AccessToken: a.AccessToken, RefreshToken: b.RefreshToken}, {AccessToken: b.AccessToken, RefreshToken: a.RefreshToken}} {
		go func() {
			<-start
			result <- f.send("POST", "/auth/logout", object{"refresh_token": pair.RefreshToken}, pair.AccessToken, "").Code
		}()
	}
	close(start)
	for range 2 {
		if status := <-result; status != 204 {
			t.Errorf("crossed logout returned %d", status)
		}
	}
	for _, p := range []TokenPair{a, b} {
		f.call(t, 401, "GET", "/user", nil, p.AccessToken, "")
	}
}

func TestCoIssuerLogoutRevocations(t *testing.T) {
	d := &sharedRevocations{tokens: map[string]time.Time{}, families: map[string]time.Time{}}
	f := setup(t, func(c *Config) { c.Denylist = d; c.Limits = map[string]RateLimit{"refresh": {Attempts: 1}} })
	access, _ := f.register(t)
	sign := func(sub string, name string, value any) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": sub, "iss": f.cfg.Issuer, "aud": f.cfg.Audience, "exp": f.nowAt.Unix() + 60, name: value})
		tok.Header["typ"] = "at+jwt"
		raw, err := tok.SignedString(f.cfg.SigningKey)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	miss := object{"refresh_token": "missing"}
	f.call(t, 204, "POST", "/auth/logout", miss, "", "")
	for _, tc := range []struct {
		sub, claim string
		id         any
		marker     string
		store      map[string]time.Time
	}{
		{"1", "jti", 4243, "4243", d.tokens},
		{"1", "fid", 4242, "4242", d.families},
		{"external", "fid", "remote", "remote", d.families},
	} {
		token := sign(tc.sub, tc.claim, tc.id)
		f.call(t, 204, "POST", "/auth/logout", miss, token, "")
		if tc.store[tc.marker].Before(f.nowAt.Add(60 * time.Second)) {
			t.Error("missing revocation", tc.marker)
		}
		f.call(t, 429, "POST", "/auth/logout", miss, sign(tc.sub, tc.claim, tc.marker), "")
	}
	// A mismatched subject for a local family cannot fall through to an external revoke.
	for _, subject := range []string{"2", "external"} {
		f.call(t, 429, "POST", "/auth/logout", miss, sign(subject, "fid", f.verify(access).Family), "")
	}
	f.call(t, 200, "GET", "/user", nil, access, "")
}

func TestRateLimitKeyPrefixes(t *testing.T) {
	for _, tc := range []struct {
		prefix   int
		ip, want string
	}{
		{20, "2001:db8:1:2:3:4:5:6", "2001:db8::/32"},
		{57, "2001:db8:1:ff:3:4:5:6", "2001:db8:1:80::/57"},
		{60, "2001:db8:1:2ff:3:4:5:6", "2001:db8:1:2f0::/60"},
		{200, "2001:db8:1:2:3:4:5:6", "2001:db8:1:2:3:4:5:6/128"},
		{0, "::1", "::/64"},
		{0, "64:ff9b:1::1.2.3.4", "64:ff9b:1::/64"},
		{0, "64:ff9b::1:0:102:304", "64:ff9b::/64"},
		{0, "64:ff9b::1:0:0", "64:ff9b::/64"},
	} {
		cfg := testConfig()
		cfg.IPv6Prefix = tc.prefix
		s, err := configure(cfg)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("GET", "https://example.test/", nil)
		req.RemoteAddr = "[" + tc.ip + "]:443"
		if got := s.RateLimitKey(web.NewRequest(req)); got != tc.want {
			t.Errorf("%s /%d produced %s, expected %s", tc.ip, tc.prefix, got, tc.want)
		}
	}
}

func TestIdentifierBucketBoundaries(t *testing.T) {
	t.Parallel()
	short := strings.Repeat("a", 190)
	for _, test := range []struct{ input, want string }{
		{"  \u200bÉLÈVE@Example.test\u200d ", "eleve@example.test"},
		{"vіctim", "victim"}, // Cyrillic i
		{"\xff", "?"},
		{"ः", "H"},
		{"㈱", "(Zhu) "},
		{"東京", "東京"}, // The framework has no mapping. Preserve the identifier.
		{short, short},
		{short + "b", "sha256:" + emailHash(short+"b")},
		{strings.Repeat("㈱", 43), "sha256:" + emailHash(strings.Repeat("(Zhu) ", 43))},
	} {
		if got := foldIdentifier(test.input); got != test.want {
			t.Errorf("foldIdentifier(%q) = %q, want %q", test.input, got, test.want)
		}
	}
}
