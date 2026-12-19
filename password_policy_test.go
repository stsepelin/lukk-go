//go:build integration

package lukk

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
)

func TestLaravelPasswordPolicy(t *testing.T) {
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	c := testConfig()
	c.PasswordReset = true
	c.ResetURL = "https://example.test/reset"
	var token string
	c.Notify = func(_ context.Context, _, _, link string) error {
		u, err := url.Parse(link)
		if err != nil {
			return err
		}
		token = u.Query().Get("token")
		return nil
	}
	const message = "Choose a stronger password."
	client := laraveltest.New(t, laravel.Options{
		Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: c}},
		Password: rule.Password.Min(10).MixedCase().Numbers().Message("Choose a stronger :attribute."),
	}, laraveltest.RefreshDatabase)
	ctx := client.Context()
	s := From(ctx)
	// Ten runes as typed, nine after composition.
	weak := "Secret12e\u0301"
	in := creds()
	in["password"], in["password_confirmation"] = weak, weak
	response := client.PostJSON("/auth/register", in).AssertStatus(422)
	if !strings.Contains(response.Body, message) {
		t.Fatal("missing host policy message")
	}
	const valid = "NewPassword1"
	in["password"], in["password_confirmation"] = valid, valid
	pair := client.PostJSON("/auth/register", in).AssertOK().JSON[TokenPair]()
	err := s.ChangePassword(ctx, "client", pair.AccessToken, PasswordChange{valid, weak, weak})
	if refusal := requireRefusal(t, err, 422, "password"); refusal.Message != message {
		t.Fatal("change did not consult host policy")
	}
	if err := s.SendResetLink(ctx, "client", "user@example.com"); err != nil || token == "" {
		t.Fatal("missing reset link", err)
	}
	reset := PasswordReset{"user@example.com", token, weak, weak}
	if refusal := requireRefusal(t, s.ResetPassword(ctx, "client", reset), 422, "password"); refusal.Message != message {
		t.Fatal("reset did not consult host policy")
	}
	reset.Password, reset.PasswordConfirmation = "Replacement2", "Replacement2"
	if err := s.ResetPassword(ctx, "client", reset); err != nil {
		t.Fatal("rejected password consumed reset link", err)
	}
	if _, err := s.Attempt(ctx, "client", reset.Email, reset.Password); err != nil {
		t.Fatal("replacement credential rejected", err)
	}
}

type unavailablePolicy struct {
	err   error
	calls int
	value string
}

func (p *unavailablePolicy) Validate(_ context.Context, field validation.Field) error {
	p.calls++
	p.value = field.String()
	return p.err
}

func TestPasswordPolicyFailure(t *testing.T) {
	policy := &unavailablePolicy{err: errors.New("policy unavailable")}
	f := setup(t, func(c *Config) {
		c.PasswordReset = true
		c.ResetURL = "https://test.example/reset"
		c.Notify = func(context.Context, string, string, string) error { return nil }
		c.NoResetTimebox = true
	})
	access, _ := f.register(t)
	f.cfg.PasswordPolicy = policy
	ctx := t.Context()
	value := "ｐassword1"
	_, err := f.Register(ctx, "client", Registration{Name: "Ada", Email: "ada@example.test", Password: value, PasswordConfirmation: value})
	if !errors.Is(err, policy.err) {
		t.Fatal("registration ignored policy failure", err)
	}
	err = f.ChangePassword(ctx, "client", access, PasswordChange{"password", value, value})
	if !errors.Is(err, policy.err) {
		t.Fatal("change ignored policy failure", err)
	}
	err = f.ResetPassword(ctx, "client", PasswordReset{"user@example.com", "token", value, value})
	if !errors.Is(err, policy.err) {
		t.Fatal("reset ignored policy failure", err)
	}
	if _, err := f.ConfirmPassword(ctx, "client", access, "password"); err != nil {
		t.Fatal("policy blocked existing credentials", err)
	}
	if policy.calls != 3 || policy.value != "password1" {
		t.Fatal("policy must see each normalized credential once")
	}
}

func TestStandalonePasswordPolicy(t *testing.T) {
	f := setup(t, func(c *Config) { c.PasswordPolicy = rule.Password.Min(10).MixedCase().Numbers() })
	_, err := f.Register(t.Context(), "client", Registration{Name: "Ada", Email: "ada@example.test", Password: "password", PasswordConfirmation: "password"})
	refusal := requireRefusal(t, err, 422, "password")
	messages := refusal.Validation.Messages("password")
	if len(messages) != 3 || !strings.Contains(messages[0], "10 characters") || !strings.Contains(messages[1], "uppercase") || !strings.Contains(messages[2], "number") {
		t.Fatal("incomplete password failures", messages)
	}
}
