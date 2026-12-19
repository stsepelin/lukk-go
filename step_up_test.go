//go:build integration

package lukk

import (
	"testing"
	"time"
)

func TestPasswordActions(t *testing.T) {
	ctx := t.Context()
	f := setup(t, func(c *Config) { c.LoginTimebox = time.Millisecond; c.Abilities = true })
	a, _ := f.register(t)
	other, err := f.StartSession(ctx, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	restricted, err := f.StartSession(ctx, 1, []string{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.ConfirmPassword(ctx, "client", "invalid", "password")
	requireRefusal(t, err, 401, "")
	_, err = f.ConfirmPassword(ctx, "client", restricted.AccessToken, "password")
	if requireRefusal(t, err, 403, "").Ability != AbilityAccount {
		t.Fatal("missing account gate")
	}
	_, err = f.ConfirmPassword(ctx, "client", a, "invalid")
	requireRefusal(t, err, 422, "password")
	proof, err := f.ConfirmPassword(ctx, "client", a, "password")
	if err != nil || proof == "" {
		t.Fatal("proof", err)
	}
	f.call(t, 423, "GET", "/auth/account/export", nil, other.AccessToken, proof)
	f.call(t, 200, "GET", "/auth/account/export", nil, a, proof)
	change := PasswordChange{CurrentPassword: "wrong", Password: "new-password", PasswordConfirmation: "new-password"}
	requireRefusal(t, f.ChangePassword(ctx, "client", a, change), 422, "current_password")
	change.CurrentPassword = "password"
	if err = f.ChangePassword(ctx, "client", a, change); err != nil {
		t.Fatal(err)
	}
	f.call(t, 423, "GET", "/auth/account/export", nil, a, proof)
	f.call(t, 401, "GET", "/user", nil, other.AccessToken, "")
	f.call(t, 200, "GET", "/user", nil, a, "")
	_, err = f.Attempt(ctx, "client", "user@example.com", "password")
	requireRefusal(t, err, 422, "email")
	if _, err = f.Attempt(ctx, "client", "user@example.com", change.Password); err != nil {
		t.Fatal(err)
	}
}

func TestPasswordLevelNeedsSessionForStepUp(t *testing.T) {
	q := &request{Server: &Server{}, a: &account{confirmed: new(int64), totp: []byte("present")}}
	if refusal, err := q.ensurePasswordLevel("password"); refusal != nil || err != nil {
		t.Fatal("no token to assess", refusal, err)
	}
	if refusal, err := q.stepUp("password"); refusal == nil || refusal.Status != 401 || err != nil {
		t.Fatal("missing session permitted", refusal, err)
	}
	q.claims = &claims{}
	if refusal, err := q.ensurePasswordLevel("password"); refusal == nil || refusal.Status != 422 || err != nil {
		t.Fatal("missing AMR accepted", refusal, err)
	}
}
