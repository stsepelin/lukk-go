package lukk

import (
	"errors"
	"net/http"
	"time"

	"go.laravel.com/web"
)

// Responses customizes successful HTTP outcomes after the database commits.
// Unset functions use the built-in response. Login also handles a completed
// second factor and passkey login. In cookie mode the refresh secret is
// removed from the supplied pair and attached to the final response by Lukk.
type Responses struct {
	Login, Refresh     func(*web.Request, TokenPair) *web.Response
	Register           func(*web.Request, LoginResult) *web.Response
	TwoFactorChallenge func(*web.Request, string) *web.Response
	// The bool reports whether Lukk will clear the refresh cookie.
	Logout            func(*web.Request, bool) *web.Response
	EmailVerification func(*web.Request) *web.Response
}

// Login and refresh can run inside an open transaction. Defer rendering
// so custom code only sees credentials that have actually been committed.
func (q *request) loginResponse(result LoginResult, err error) (*web.Response, error) {
	if err != nil {
		return actionResponse(nil, err)
	}
	q.outcome = &result
	return nil, nil
}

func (q *request) renderTokens(op string) *web.Response {
	handlers := q.cfg.Responses
	result := *q.outcome
	if result.ChallengeToken != "" {
		if fn := handlers.TwoFactorChallenge; fn != nil {
			return fn(q.r, result.ChallengeToken)
		}
		return web.JSON(object{"two_factor": true, "challenge_token": result.ChallengeToken})
	}
	if result.Pair != nil && q.cfg.CookieMode {
		pair := *result.Pair
		q.refreshCookie = q.cookie(pair.RefreshToken, pair.RefreshExpires)
		pair.RefreshToken = ""
		result.Pair = &pair
	}
	if result.Registered {
		if fn := handlers.Register; fn != nil {
			return fn(q.r, result)
		}
		if result.Pair == nil {
			return web.Created(object{"registered": true, "requires_verification": result.RequiresVerification})
		}
	} else if op == "refresh" {
		if fn := handlers.Refresh; fn != nil {
			return fn(q.r, *result.Pair)
		}
	} else if fn := handlers.Login; fn != nil {
		return fn(q.r, *result.Pair)
	}
	return web.JSON(result.Pair)
}

func (q *request) finishResponse(op string, res *web.Response) *web.Response {
	handlers := q.cfg.Responses
	switch {
	case q.outcome != nil:
		res = q.renderTokens(op)
	case (op == "logout" || op == "logout-all") && res.Status == http.StatusNoContent && handlers.Logout != nil:
		res = handlers.Logout(q.r, q.refreshCookie != nil)
	case op == "email" && q.r.Method == http.MethodGet && (res.Status == http.StatusNoContent || res.Status == http.StatusFound) && handlers.EmailVerification != nil:
		res = handlers.EmailVerification(q.r)
	}
	if res != nil && op != "" && (res.Status == 0 || res.Status >= 200 && res.Status < 300 || op == "email" && res.Status == http.StatusFound) {
		if res.Header == nil {
			res.Header = make(http.Header)
		}
		if hook := q.cfg.Hooks.ResponseUsing; hook != nil {
			res = hook(q.r, op, res)
		}
	}
	if res == nil {
		return web.Fail(errors.New("lukk: response handler returned nil"))
	}
	if res.Header == nil {
		res.Header = make(http.Header)
	}
	if res.Status == http.StatusUnauthorized && res.Header.Get("WWW-Authenticate") == "" {
		res.Header.Set("WWW-Authenticate", "Bearer")
	}
	// Always honor a committed logout. Never deliver a live credential
	// when a custom renderer turns a successful action into an error.
	if q.refreshCookie != nil && (q.refreshCookie.MaxAge < 0 || res.Status == 0 || res.Status >= 200 && res.Status < 400) {
		// Laravel's WithCookie fills an empty domain from session.domain and
		// can override Secure. A __Host- cookie must never inherit a domain.
		res.Header.Add("Set-Cookie", q.refreshCookie.String())
	}
	// Include the legacy no-cache directive on successful auth responses.
	// Apply this after custom renderers so a replacement response cannot
	// inadvertently make credentials or private account data cacheable.
	if res.Status >= 200 && res.Status < 300 {
		return res.WithHeader("Cache-Control", "no-store, private").WithHeader("Pragma", "no-cache")
	}
	return res.WithHeader("Cache-Control", "no-store")
}

func (q *request) cookie(value string, expires int64) *http.Cookie {
	c := &http.Cookie{Name: q.cfg.CookieName, Value: value, Path: "/", HttpOnly: true, Secure: q.cfg.CookieSecure == nil || *q.cfg.CookieSecure, SameSite: http.SameSiteStrictMode}
	if value == "" {
		c.MaxAge = -1
		c.Expires = time.Unix(1, 0)
	} else if expires != 0 {
		c.Expires = time.Unix(max(q.Server.now().Unix()+1, expires), 0)
	} else if minutes := q.cfg.RefreshTTL / 60; minutes > 0 {
		c.Expires = q.Server.now().Add(time.Duration(minutes) * time.Minute)
	}
	return c
}
