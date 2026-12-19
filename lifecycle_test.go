//go:build integration

package lukk

import (
	"context"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/mailtest"
	"go.laravel.com/web"
)

func TestLaravelIdentityEvents(t *testing.T) {
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	c := testConfig()
	c.EmailVerification, c.PasswordReset, c.RevokePasskeysOnReset = true, true, true
	c.AuthURL, c.ResetURL, c.URLKey = "https://test.example/auth", "https://test.example/reset?lang=et", secret()
	var events []string
	links := map[string]*url.URL{}
	c.Notify = func(_ context.Context, _, kind, link string) error {
		uri, err := url.Parse(link)
		if err != nil {
			t.Fatal("invalid notification link")
		}
		links[kind] = uri
		return nil
	}
	client := laraveltest.New(t, laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: c}}, Listeners: []laravel.Listener{
		laravel.Listen(func(_ context.Context, e auth.Registered[Principal]) error {
			if e.User.ID != 1 || e.User.Verified {
				t.Error("wrong registration identity")
			}
			events = append(events, "registered")
			return nil
		}),
		laravel.Listen(func(_ context.Context, e auth.EmailVerified[Principal]) error {
			if e.User.ID != 1 || !e.User.Verified {
				t.Error("wrong verification identity")
			}
			events = append(events, "verified")
			return nil
		}),
		laravel.Listen(func(ctx context.Context, e auth.PasswordResetLinkSent[Principal]) error {
			if db.InTransaction(ctx) || links["reset"] == nil || e.User.ID != 1 {
				t.Error("event before reset link delivery")
			}
			events = append(events, "sent")
			return nil
		}),
		laravel.Listen(func(_ context.Context, e auth.PasswordReset[Principal]) error {
			if e.User.ID != 1 || !e.User.Verified {
				t.Error("wrong reset identity")
			}
			events = append(events, "reset")
			return nil
		}),
		laravel.Listen(func(_ context.Context, e Event) error {
			if e.Kind == PasskeyDeleted {
				events = append(events, "deleted "+e.CredentialID)
			}
			if e.Kind == PasswordChanged {
				t.Error("a reset emitted PasswordChanged")
			}
			return nil
		}),
	}}, laraveltest.RefreshDatabase)
	client.PostJSON("/auth/register", creds()).AssertOK()
	if links["verify"] == nil {
		t.Fatal("no verification link")
	}
	for range 2 {
		client.GetJSON(links["verify"].RequestURI()).AssertStatus(204)
	}
	ctx := client.Context()
	for _, id := range []string{"passkey-a", "passkey-b"} {
		if _, err := From(ctx).db.Exec(ctx, "INSERT INTO lukk_credentials(id,user_id,created,credential) VALUES(?,1,1,?)", id, []byte("opaque")); err != nil {
			t.Fatal(err)
		}
	}
	client.PostJSON("/auth/forgot-password", creds()).AssertOK()
	if links["reset"] == nil || links["reset"].Query().Get("lang") != "et" {
		t.Fatal("lost reset destination query")
	}
	data := creds()
	data["token"] = links["reset"].Query().Get("token")
	client.PostJSON("/auth/reset-password", data).AssertOK()
	client.PostJSON("/auth/reset-password", data).AssertStatus(422)
	if !slices.Equal(events, []string{"registered", "verified", "sent", "reset", "deleted passkey-a", "deleted passkey-b"}) {
		t.Fatalf("events %v", events)
	}
}

func TestBrowserVerificationRedirect(t *testing.T) {
	for _, prefix := range []string{"", "?lang=et"} {
		var link string
		target := "https://test.example/done" + prefix
		f := setup(t, func(c *Config) {
			c.EmailVerification = true
			c.AuthURL, c.VerifiedURL, c.URLKey = c.Issuer+"/auth", target, secret()
			c.Hooks.ResponseUsing = func(_ *web.Request, op string, res *web.Response) *web.Response {
				return res.WithHeader("X-Operation", op)
			}
			c.Notify = func(_ context.Context, _, _, value string) error { link = value; return nil }
		})
		f.register(t)
		u, err := url.Parse(link)
		if err != nil || u.Path == "" {
			t.Fatal("invalid verification link")
		}
		want := target + "?verified=1"
		if prefix != "" {
			want = target + "&verified=1"
		}
		for accept, status := range map[string]int{"application/problem+json": 204, "application/json, text/html": 204, "text/html, application/json;q=0.2": 302, "*/*": 302} {
			r := httptest.NewRequest("GET", u.RequestURI(), nil)
			r.Header.Set("Accept", accept)
			w := httptest.NewRecorder()
			f.h.ServeHTTP(w, r)
			if w.Code != status {
				t.Errorf("%s: got %d", accept, w.Code)
			}
			if w.Header().Get("X-Operation") != "email" {
				t.Errorf("verification response skipped hook for %s", accept)
			}
			if status == 302 && (w.Header().Get("Location") != want || w.Header().Get("Referrer-Policy") != "no-referrer") {
				t.Errorf("wrong verification redirect for %s", accept)
			}
		}
	}
}

func TestGuardScopedLockoutExport(t *testing.T) {
	f := setup(t, func(c *Config) { c.LockoutAttempts = 3; c.LoginTimebox = time.Millisecond })
	a, _ := f.register(t)
	proof := f.call(t, 200, "POST", "/auth/confirm-password", creds(), a, "")["confirmation_token"].(string)
	other := f.cfg
	other.Guard = "other"
	other.Audience = "staff"
	server, err := NewWithDatabase(f.db, other)
	if err != nil {
		t.Fatal(err)
	}
	g := serveFixture(t, server)
	wrong := creds()
	wrong["password"] = "no"
	for _, client := range []*fixture{f, g} {
		client.call(t, 422, "POST", "/auth/login", wrong, "", "")
	}
	result := f.call(t, 200, "GET", "/auth/account/export", nil, a, proof)
	locks := result["lockouts"].([]any)
	if len(locks) != 2 {
		t.Fatalf("expected identifier and account lockouts: %v", locks)
	}
	for _, item := range locks {
		lock := item.(object)
		if lock["purpose"] != "login" || lock["first_failed_at"] == nil || lock["attempts"] != float64(1) {
			t.Fatalf("incorrect lockout summary %v", lock)
		}
	}
}

func TestLockoutTransitionEvents(t *testing.T) {
	for _, existing := range []bool{false, true} {
		var locked, released []string
		f := setup(t, func(c *Config) {
			c.LockoutAttempts = 1
			c.ReleaseAfter = 60
			c.LoginTimebox = time.Millisecond
			c.Hooks.OnEvent = func(_ context.Context, e Event) {
				switch e.Kind {
				case AccountLocked:
					locked = append(locked, e.Subject)
				case AccountReleased:
					released = append(released, e.Subject)
				}
			}
		})
		want := []string{"idn:sha256:" + emailHash("user@example.com")}
		if existing {
			f.register(t)
			want = append(want, "id:1")
		}
		wrong := creds()
		wrong["password"] = "wrong"
		f.call(t, 422, "POST", "/auth/login", wrong, "", "")
		f.call(t, 423, "POST", "/auth/login", wrong, "", "")
		for range 2 {
			if err := f.Release(t.Context(), "USER@example.com", "login"); err != nil {
				t.Fatal(err)
			}
		}
		slices.Sort(locked)
		slices.Sort(released)
		slices.Sort(want)
		if !slices.Equal(locked, want) || !slices.Equal(released, want) {
			t.Fatalf("locked %v released %v", locked, released)
		}
		f.call(t, 422, "POST", "/auth/login", wrong, "", "")
		f.nowAt = f.nowAt.Add(time.Minute + time.Nanosecond)
		if err := f.Release(t.Context(), "user@example.com", "login"); err != nil {
			t.Fatal(err)
		}
		if len(released) != len(want) {
			t.Fatal("expired locks announced as manual releases")
		}
	}
}

func TestLaravelMailDelivery(t *testing.T) {
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	c := testConfig()
	c.EmailVerification, c.PasswordReset = true, true
	c.AuthURL, c.ResetURL, c.URLKey = "https://test.example/auth", "https://test.example/reset", secret()
	client := laraveltest.New(t, laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: c}}}, laraveltest.RefreshDatabase)
	fake := mailtest.New(client)
	client.PostJSON("/auth/register", creds()).AssertOK()
	client.PostJSON("/auth/forgot-password", creds()).AssertOK()
	emails := fake.Emails()
	if len(emails) != 2 {
		t.Fatalf("expected verification and reset messages, got %d", len(emails))
	}
	for i, subject := range []string{"Verify your email", "Reset your password"} {
		if emails[i].Subject != subject || !emails[i].HasTo("user@example.com") {
			t.Fatal("wrong message", i)
		}
	}
	_, signed, ok := strings.Cut(emails[0].Text, "\n\n")
	link, err := url.Parse(signed)
	if !ok || err != nil || link.Host != "test.example" {
		t.Fatal("invalid verification link")
	}
	ctx := client.Context()
	if err = From(ctx).VerifyEmail(ctx, "client", link); err != nil {
		t.Fatal(err)
	}
	_, raw, ok := strings.Cut(emails[1].Text, "\n\n")
	reset, err := url.Parse(raw)
	if !ok || err != nil || reset.Host != "test.example" || reset.Path != "/reset" {
		t.Fatal("invalid password link")
	}
	if err = From(ctx).ResetPassword(ctx, "client", PasswordReset{"user@example.com", reset.Query().Get("token"), "replacement", "replacement"}); err != nil {
		t.Fatal(err)
	}
}
