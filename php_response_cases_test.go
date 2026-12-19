//go:build integration && conformance

package lukk

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.laravel.com/web"
)

func replayResponseCase(t *testing.T, op string, raw json.RawMessage) any {
	t.Helper()
	switch op {
	case "userResource":
		args := probeRead[[]json.RawMessage](t, raw)
		p := Principal{ID: probeRead[int64](t, args[0])}
		if verified := probeRead[*bool](t, args[1]); verified == nil {
			p.Subject = strconv.FormatInt(p.ID, 10)
			p.server = &Server{cfg: Config{Users: HostUsers[hostAdmin]{}}}
		} else {
			p.Verified = *verified
		}
		// A host can extend a resource without serializing the principal.
		return struct {
			UserResource
			Email *string `json:"email,omitempty"`
		}{p.Resource(), probeRead[*string](t, args[2])}
	case "verifyResponse":
		args := probeRead[[]json.RawMessage](t, raw)
		req := httptest.NewRequest("GET", "/auth/email/verify", nil)
		if probeRead[bool](t, args[1]) {
			req.Header.Set("Accept", "application/json")
		}
		q := request{Server: &Server{cfg: Config{VerifiedURL: probeRead[string](t, args[0])}}, r: web.NewRequest(req)}
		response := q.verificationResponse()
		return []any{response.Status, response.Header.Get("Location")}
	}
	opts := probeRead[struct {
		Guard                      string
		Cookie, Secure, Clear      bool
		TTL, Now, Expires, Seconds int64
	}](t, raw)
	f := setup(t, func(c *Config) {
		c.CookieMode, c.Guard, c.CookieSecure, c.RefreshTTL = opts.Cookie, opts.Guard, &opts.Secure, opts.TTL
		if opts.Guard != "api" {
			if err := c.inheritGuard(Config{}); err != nil {
				t.Fatal(err)
			}
		}
	})
	f.nowAt = time.Unix(opts.Now, 0)
	action := strings.ToLower(strings.TrimPrefix(op, "response."))
	req := httptest.NewRequest("POST", "/auth/"+action, nil)
	q := request{Server: f.Server, r: web.NewRequest(req), proof: true}
	var response *web.Response
	cookieValue := "refresh"
	if action == "logout" {
		if opts.Clear {
			req.AddCookie(&http.Cookie{Name: f.cfg.CookieName, Value: cookieValue})
		}
		cookieValue = ""
		var err error
		response, err = logout(&q)
		if err != nil {
			t.Fatal(err)
		}
	} else {
		q.outcome = &LoginResult{Pair: &TokenPair{AccessToken: "access", RefreshToken: cookieValue, TokenType: "Bearer", ExpiresIn: opts.Seconds, RefreshExpires: opts.Expires}}
	}
	response = q.finishResponse(action, response)
	cookies := []any{}
	for _, c := range (&http.Response{Header: response.Header}).Cookies() {
		var expiry int64
		if !c.Expires.IsZero() {
			expiry = c.Expires.Unix()
			if expiry < opts.Now {
				expiry = -1
			}
		}
		cookies = append(cookies, []any{c.Name, c.Value == cookieValue, c.Path, c.Domain, c.Secure, c.HttpOnly, map[http.SameSite]string{http.SameSiteStrictMode: "strict"}[c.SameSite], expiry})
	}
	result := object{"status": response.Status, "cookies": cookies}
	if action != "logout" {
		body := probeRead[object](t, response.Body)
		var refresh any
		if value, ok := body["refresh_token"]; ok {
			refresh = value == cookieValue
		}
		result["body"] = []any{body["access_token"] == "access", body["token_type"], body["expires_in"], refresh}
		result["cache"] = []any{response.Header.Get("Cache-Control"), response.Header.Get("Pragma")}
	}
	return result
}
