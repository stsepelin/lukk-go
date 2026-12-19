//go:build integration && conformance

package lukk

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/model"
	"go.laravel.com/web"
)

func replayHTTPBoundary(t *testing.T, op string, raw json.RawMessage) any {
	t.Helper()
	ctx := t.Context()
	r := web.NewRequest(httptest.NewRequest("GET", "/", nil))
	switch op {
	case "logoutGate":
		f := setup(t, func(c *Config) { c.Limits = map[string]RateLimit{"refresh": {Attempts: 1}} })
		status := func(path string) int {
			rec := httptest.NewRecorder()
			f.h.ServeHTTP(rec, httptest.NewRequest("POST", "/auth/"+path, nil))
			return rec.Code
		}
		status("refresh")
		if status("refresh") != 429 {
			t.Fatal("refresh route budget was not exhausted")
		}
		code := status("logout")
		if code != 204 {
			t.Fatal("logout with no credentials", code)
		}
		return []bool{code == 401, code == 429}
	case "malformedRecovery":
		f := setup(t, func(c *Config) { c.TwoFactor = true })
		f.register(t)
		if _, err := f.db.ExecContext(ctx, "INSERT INTO lukk_recovery(user_id,digest) VALUES(1,?)", []byte(probeRead[string](t, raw))); err != nil {
			t.Fatal(err)
		}
		n, err := f.RecoveryCodesRemaining(ctx, "1")
		if err != nil {
			t.Fatal(err)
		}
		return n
	case "tokenlessLevel":
		q := request{a: &account{confirmed: new(int64), totp: []byte("present")}, Server: &Server{}}
		refusal, err := q.ensurePasswordLevel("password")
		if err != nil {
			t.Fatal(err)
		}
		return refusal == nil
	case "retryWindow":
		e := &AuthError{Status: 429, RetryAfter: time.Duration(probeRead[int64](t, raw)) * time.Second}
		delay, err := strconv.Atoi(e.Respond(r).Header.Get("Retry-After"))
		if err != nil {
			t.Fatal(err)
		}
		return delay
	case "retryHeader", "customChallenge":
		s, err := configure(testConfig())
		if err != nil {
			t.Fatal(err)
		}
		q := request{Server: s, r: r}
		if op == "customChallenge" {
			response := q.finishResponse("", web.JSON(object{}).WithStatus(401).WithHeader("WWW-Authenticate", probeRead[string](t, raw)))
			return []any{s.JWKS(r).Header.Get("WWW-Authenticate") != "", response.Header.Get("WWW-Authenticate")}
		}
		args := probeRead[[]json.RawMessage](t, raw)
		refusal := q.rateError("login", probeRead[int64](t, args[0]))
		plain := q.finishResponse("", refusal.Respond(r))
		custom := q.finishResponse("", refusal.Respond(r).WithHeader("Retry-After", probeRead[string](t, args[1])))
		return []string{plain.Header.Get("Retry-After"), custom.Header.Get("Retry-After")}
	case "guestGate":
		return RequireAbility(probeRead[string](t, raw)).Handle(r, func(*web.Request) *web.Response { return web.NoContent() }).Status
	case "storedGrant":
		f := setup(t, nil)
		f.register(t)
		var scopes []*string
		for _, grant := range probeRead[[][]string](t, raw) {
			pair, err := f.StartSession(ctx, 1, grant)
			if err != nil {
				t.Fatal(err)
			}
			family, _, err := f.cfg.RefreshTokens.FindByHash(f.db.Context(ctx), f.cfg.Guard, f.refreshDigest(pair.RefreshToken))
			if err != nil {
				t.Fatal(err)
			}
			scopes = append(scopes, family.Scope)
		}
		return scopes
	case "plainGate", "plainResend":
		return replayPlainAccount(t, op, r)
	case "verificationLookups", "missingVerifier":
		return replayVerification(t, op)
	}
	t.Fatal("unrecognized boundary")
	return nil
}

func replayPlainAccount(t *testing.T, op string, r *web.Request) any {
	t.Helper()
	users := HostUsers[hostAdmin]{Namespace: "admins", Provider: &adminProvider{}, Profile: func(u hostAdmin) HostProfile { return HostProfile{Name: u.Name, Email: u.Email} }}
	f := setup(t, func(c *Config) {
		c.Users, c.Registration, c.EmailVerification = users, false, true
		c.AuthURL, c.URLKey = c.Issuer+"/auth", secret()
		c.Notify = func(context.Context, string, string, string) error {
			t.Fatal("notified a non-verifying account")
			return nil
		}
	})
	ctx := f.db.Context(t.Context())
	createHostTables(t, ctx)
	admin := hostAdmin{Name: "Test", Email: "plain@example.com", Password: "unused"}
	if err := model.Create(ctx, &admin); err != nil {
		t.Fatal(err)
	}
	id, err := users.Link(ctx, admin.AuthIdentifier())
	if err != nil {
		t.Fatal(err)
	}
	pair, err := f.StartSession(ctx, id, nil)
	if err != nil {
		t.Fatal(err)
	}
	if op == "plainResend" {
		return f.send("POST", "/auth/email/verification-notification", nil, pair.AccessToken, "").Code
	}
	p, err := f.ClaimSession(ctx, pair.AccessToken)
	if err != nil || p == nil {
		t.Fatal("claim", err)
	}
	return string(RequireVerifiedEmail().Handle(f.ActingAs(r, *p), func(*web.Request) *web.Response { return &web.Response{Body: []byte("passed")} }).Body)
}

type verificationDirectory struct {
	DatabaseUsers
	reads   int
	missing bool
}

func (d *verificationDirectory) FindByID(ctx context.Context, id int64) (models.User, error) {
	d.reads++
	if d.missing {
		return models.User{}, sql.ErrNoRows
	}
	return d.DatabaseUsers.FindByID(ctx, id)
}
func replayVerification(t *testing.T, op string) any {
	t.Helper()
	directory := new(verificationDirectory)
	var signed string
	f := setup(t, func(c *Config) {
		c.Users = directory
		c.EmailVerification = true
		c.AuthURL, c.URLKey = c.Issuer+"/auth", secret()
		c.Notify = func(_ context.Context, _, _, link string) error { signed = link; return nil }
	})
	f.register(t)
	link, err := url.Parse(signed)
	if err != nil || signed == "" {
		t.Fatal("missing verification link")
	}
	directory.reads = 0
	directory.missing = op == "missingVerifier"
	err = f.VerifyEmail(t.Context(), "client", link)
	if directory.missing {
		return requireRefusal(t, err, 403, "") != nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return directory.reads
}
