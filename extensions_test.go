//go:build integration

package lukk

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/auth"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func TestCustomLoginField(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t, func(c *Config) {
		c.Identifier = "employee_id"
		c.LowercaseIdentifiers = true
		c.LockoutAttempts = 2
		c.LoginTimebox = time.Millisecond
	})
	body := creds()
	delete(body, "email")
	body["employee_id"] = " AbC-123 "
	f.call(t, 200, "POST", "/auth/register", body, "", "")
	f.call(t, 422, "POST", "/auth/register", body, "", "")
	if login, err := f.Attempt(ctx, "caller", "abc-123", "password"); err != nil || login.Pair == nil {
		t.Fatal("custom identifier", err)
	}
	f.call(t, 422, "POST", "/auth/login", creds(), "", "")
	var calls int
	f.cfg.Hooks.AuthenticateCredentials = func(ctx context.Context, in LoginCredentials) (int64, error) {
		calls++
		if in.Field != "employee_id" || in.Request != nil && in.Identifier != "abc-123" {
			t.Fatal("wrong field or normalization")
		}
		if in.Fields["ticket"] == "approved" {
			return 1, nil
		}
		return 0, nil
	}
	// No fallback to a valid password when the host refuses the attempt.
	f.call(t, 422, "POST", "/auth/login", body, "", "")
	body["ticket"] = "approved"
	f.call(t, 200, "POST", "/auth/login", body, "", "")
	for range 2 {
		_, err := f.Attempt(ctx, "caller", "ABC-123", "password")
		requireRefusal(t, err, 422, "employee_id")
	}
	_, err := f.AttemptWith(ctx, "caller", body)
	requireRefusal(t, err, 423, "employee_id")
	if calls != 4 {
		t.Fatal("hook ran on a locked identifier", calls)
	}
	for _, alias := range []object{{"ticket": "approved"}, {"employee_id": "alias", "ticket": "approved"}} {
		_, err = f.AttemptWith(ctx, "caller", alias)
		requireRefusal(t, err, 423, "employee_id")
	}
}

type verifyFunc func(context.Context, string) (*AccessClaims, error)

func (fn verifyFunc) Verify(ctx context.Context, raw string) (*AccessClaims, error) {
	return fn(ctx, raw)
}

func TestInboundVerifier(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	ctx := t.Context()
	access, _ := f.register(t)
	original := *f.verify(access)
	current := original
	outage := errors.New("verifier offline")
	f.cfg.TokenVerifier = verifyFunc(func(_ context.Context, raw string) (*AccessClaims, error) {
		switch raw {
		case "opaque":
			return &current, nil
		case "error":
			return nil, outage
		}
		return nil, nil
	})
	f.call(t, 401, "GET", "/user", nil, access, "")
	f.call(t, 200, "GET", "/user", nil, "opaque", "")
	if proof, err := f.ConfirmPassword(ctx, "caller", "opaque", "password"); err != nil || proof == "" {
		t.Fatal("custom credential rejected", err)
	}
	for _, mutate := range []func(*AccessClaims){
		func(c *AccessClaims) { c.Subject = "2" }, func(c *AccessClaims) { c.Issuer = "other" }, func(c *AccessClaims) { c.Audience = jwt.ClaimStrings{"other"} },
		func(c *AccessClaims) { c.ExpiresAt = nil }, func(c *AccessClaims) { c.ExpiresAt = jwt.NewNumericDate(f.nowAt.Add(-time.Hour)) },
		func(c *AccessClaims) { c.Family = "other" }, func(c *AccessClaims) { c.NotBefore = nil }, func(c *AccessClaims) { c.ID = "" }, func(c *AccessClaims) { c.IssuedAt = nil },
	} {
		current = original
		mutate(&current)
		f.call(t, 401, "GET", "/user", nil, "opaque", "")
	}
	current = original
	if _, err := f.Verify(ctx, "error"); !errors.Is(err, outage) {
		t.Fatal(err)
	}
	if err := f.EndSession(ctx, "error", nil, "caller"); !errors.Is(err, outage) {
		t.Fatal(err)
	}
	if err := f.EndSession(ctx, access, nil, "caller"); err != nil {
		t.Fatal(err)
	}
	f.call(t, 200, "GET", "/user", nil, "opaque", "")
	if err := f.RevokeAccess(ctx, "opaque"); err != nil {
		t.Fatal(err)
	}
	f.call(t, 401, "GET", "/user", nil, "opaque", "")
}

type sharedRevocations struct {
	tokens, families  map[string]time.Time
	readErr, writeErr error
}

func (d *sharedRevocations) Revoked(_ context.Context, jti, fid string) (bool, error) {
	return !d.tokens[jti].IsZero() || !d.families[fid].IsZero(), d.readErr
}
func (d *sharedRevocations) RevokeToken(_ context.Context, id string, until time.Time) error {
	if d.writeErr == nil {
		d.tokens[id] = until
	}
	return d.writeErr
}
func (d *sharedRevocations) RevokeFamily(_ context.Context, id string, until time.Time) error {
	if d.writeErr == nil {
		d.families[id] = until
	}
	return d.writeErr
}

func TestSharedRevocations(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	d := &sharedRevocations{tokens: map[string]time.Time{}, families: map[string]time.Time{}}
	f := setup(t, func(c *Config) { c.Denylist = d })
	access, refresh := f.register(t)
	c := f.verify(access)
	outage := errors.New("store offline")
	d.readErr = outage
	if _, err := f.ClaimSession(ctx, access); !errors.Is(err, outage) {
		t.Fatal(err)
	}
	if _, err := f.RotateRefreshToken(ctx, refresh); !errors.Is(err, outage) {
		t.Fatal(err)
	}
	d.readErr = nil
	d.writeErr = outage
	if err := f.EndSession(ctx, access, nil, "caller"); !errors.Is(err, outage) {
		t.Fatal(err)
	}
	d.writeErr = nil
	f.call(t, 200, "GET", "/user", nil, access, "")
	if err := f.RevokeAccess(ctx, access); err != nil || d.tokens[c.ID].Before(c.ExpiresAt.Time) {
		t.Fatal("token denial", err)
	}
	rotated, err := f.RotateRefreshToken(ctx, refresh)
	if err != nil {
		t.Fatal(err)
	}
	d.families[c.Family] = f.nowAt.Add(time.Hour)
	f.call(t, 401, "GET", "/user", nil, rotated.AccessToken, "")
	if _, err = f.RotateRefreshToken(ctx, rotated.RefreshToken); !errors.Is(err, ErrInvalidRefreshToken) {
		t.Fatal(err)
	}
	delete(d.families, c.Family)
	other, err := f.Attempt(ctx, "caller", "user@example.com", "password")
	if err != nil {
		t.Fatal(err)
	}
	if err = f.RevokeSessions(ctx, 1, c.Family); err != nil || len(d.families) != 1 || d.families[f.verify(other.Pair.AccessToken).Family].IsZero() {
		t.Fatal("bulk revocation", err)
	}
	if _, err = f.RotateRefreshToken(ctx, rotated.RefreshToken); !errors.Is(err, ErrInvalidRefreshToken) {
		t.Fatal("expired shared marker restored the session", err)
	}
	fresh, err := f.StartSession(ctx, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	fid := f.verify(fresh.AccessToken).Family
	if err = f.EndSession(ctx, "", []string{fresh.RefreshToken}, "caller"); err != nil || d.families[fid].IsZero() {
		t.Fatal("refresh logout", err)
	}
}

func TestReplacementRegistrationRules(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) {
		c.LoginTimebox = time.Millisecond
		c.Hooks.RegistrationRules = func(_ context.Context, in RegistrationInput) (map[string]any, error) {
			if in.Fields["invite"] != "allowed" || in.NormalizedPassword != "password" {
				return nil, validationError(fieldErrors{"invite": "Invalid invitation."})
			}
			return object{"email": in.Fields["email"], "name": in.Fields["name"], "password": in.Fields["password"]}, nil
		}
	})
	body := object{"invite": "allowed", "password": "ｐassword", "email": "new@example.com", "name": "New"}
	f.call(t, 200, "POST", "/auth/register", body, "", "")
	if login, err := f.Attempt(t.Context(), "caller", "new@example.com", "password"); err != nil || login.Pair == nil {
		t.Fatal(err)
	}
	f.call(t, 422, "POST", "/auth/register", creds(), "", "")
	for _, bad := range []any{"nul\x00string", []string{"password"}} {
		body["password"] = bad
		result := f.call(t, 422, "POST", "/auth/register", body, "", "")
		if result["errors"].(object)["password"] == nil {
			t.Fatal("missing password safety check")
		}
	}
	f.cfg.Hooks.RegistrationRules = func(_ context.Context, in RegistrationInput) (map[string]any, error) {
		if in.Request != nil || in.Fields["invite"] != "one-time" {
			t.Fatal("wrong registration input")
		}
		return object{"invite": in.Fields["invite"]}, nil
	}
	f.cfg.Hooks.RegisterUsing = func(ctx context.Context, u *models.User, fields map[string]any) error {
		if len(fields) != 1 || fields["invite"] != "one-time" || len(u.Password) != 0 {
			t.Fatal("unvalidated registration data")
		}
		email := "invited@example.com"
		u.Email = &email
		return model.Create(ctx, u)
	}
	result, err := f.Register(t.Context(), "caller", Registration{Extra: object{"invite": "one-time", "admin": true}})
	if err != nil || !result.Registered {
		t.Fatal(err)
	}
}

func TestGuardRevocationBoundaries(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	api := &sharedRevocations{tokens: map[string]time.Time{}, families: map[string]time.Time{}}
	f := setup(t, func(c *Config) { c.Denylist = api })
	original, _ := f.register(t)
	cfg := f.cfg
	staff := &sharedRevocations{tokens: map[string]time.Time{}, families: map[string]time.Time{}}
	cfg.Guard, cfg.Audience, cfg.Denylist = "staff", "staff", staff
	s, err := NewWithDatabase(f.db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.StartSession(ctx, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.RevokeSessionsForSubject(ctx, "1", ""); err != nil {
		t.Fatal(err)
	}
	if len(api.families) != 1 || len(staff.families) != 0 {
		t.Fatal("revocation crossed guards")
	}
	f.call(t, 401, "GET", "/user", nil, original, "")
	if c, err := s.Verify(ctx, other.AccessToken); err != nil || c == nil {
		t.Fatal("other guard lost session", err)
	}
	if err = s.RevokeSession(ctx, s.verify(other.AccessToken).Family); err != nil || len(staff.families) != 1 {
		t.Fatal("single family", err)
	}
}

func TestStandaloneConfirmation(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { c.Guard = "staff" })
	access, _ := f.register(t)
	proof, err := f.ConfirmPassword(t.Context(), "caller", access, "password")
	if err != nil {
		t.Fatal(err)
	}
	r := routing.New()
	r.Middleware(auth.Via(f.Authenticate), RequireConfirmation()).Get("/sensitive", func(*web.Request) *web.Response { return web.NoContent() })
	handler, err := r.Handler()
	if err != nil {
		t.Fatal(err)
	}
	f.h = &web.Kernel{Handler: handler}
	f.call(t, 423, "GET", "/sensitive", nil, access, "")
	f.call(t, 204, "GET", "/sensitive", nil, access, proof)
}

func TestSessionManagementActions(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t, nil)
	current, _ := f.register(t)
	restricted, err := f.StartSession(ctx, 1, []string{})
	if err != nil {
		t.Fatal(err)
	}
	requireRefusal(t, f.RevokeAllSessions(ctx, restricted.AccessToken), 403, "")
	requireRefusal(t, f.RevokeOtherSessions(ctx, restricted.AccessToken), 403, "")
	requireRefusal(t, f.RevokeOtherSessions(ctx, "unknown"), 401, "")
	families, err := f.SessionsForSubject(ctx, "1")
	if err != nil || len(families) != 2 {
		t.Fatal("session list", err)
	}
	if err = f.RevokeOtherSessions(ctx, current); err != nil {
		t.Fatal(err)
	}
	f.call(t, 401, "GET", "/user", nil, restricted.AccessToken, "")
	f.call(t, 200, "GET", "/user", nil, current, "")
	if err = f.RevokeAllSessions(ctx, current); err != nil {
		t.Fatal(err)
	}
	f.call(t, 401, "GET", "/user", nil, current, "")
	families, err = f.SessionsForSubject(ctx, "1")
	if err != nil || len(families) != 2 || families[0].Revoked == nil || families[1].Revoked == nil {
		t.Fatal("revocation history", err)
	}
}

func TestStoredPasswordRules(t *testing.T) {
	t.Parallel()
	const typed = "ｐａｓｓｗｏｒｄ"
	repeated := object{"values": []any{typed, "other"}}
	calls := 0
	f := setup(t, func(c *Config) {
		c.Hooks.RegistrationRules = func(_ context.Context, in RegistrationInput) (map[string]any, error) {
			calls++
			if in.CheckingStoredPassword {
				values := in.Fields["confirm"].(object)["values"].([]any)
				if values[0] != "password" || values[1] != "other" || in.Fields["password"] != values[0] {
					t.Fatal("incorrect nested confirmation")
				}
				return nil, validationError(fieldErrors{"name": "only the first pass should validate the name"})
			}
			return in.Fields, nil
		}
	})
	result, err := f.Register(t.Context(), "caller", Registration{Name: "User", Email: "nested@example.test", Password: typed, Extra: object{"confirm": repeated}})
	if err != nil || !result.Registered || calls != 2 || repeated["values"].([]any)[0] != typed {
		t.Fatal("validation mutated input or used other fields from second pass", err)
	}
}
