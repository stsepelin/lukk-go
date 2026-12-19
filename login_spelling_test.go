//go:build integration

package lukk

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"testing"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/auth"
	"go.laravel.com/db"
)

type phoneMember[P any] struct {
	ID       int64
	Number   P `db:"phone"`
	Password string
}

func (phoneMember[P]) TableName() string         { return "phone_members" }
func (u phoneMember[P]) AuthIdentifier() string  { return strconv.FormatInt(u.ID, 10) }
func (u phoneMember[P]) AuthPassword() string    { return u.Password }
func (phoneMember[P]) AuthRememberToken() string { return "" }

type opaquePhone struct{ digits int64 }

func (p *opaquePhone) Scan(value any) error { p.digits = value.(int64); return nil }

type printablePhone struct{ opaquePhone }

func (p printablePhone) String() string { return strconv.FormatInt(p.digits, 10) }

func phoneUsers[P any]() HostUsers[phoneMember[P]] {
	return HostUsers[phoneMember[P]]{Namespace: "phones", Provider: auth.ModelUsers[phoneMember[P]]{Username: "phone"}}
}

func phoneFixture(t *testing.T, users UserProvider, attempts int) *fixture {
	t.Helper()
	f := setup(t, func(c *Config) {
		c.Registration = false
		c.Identifier = "phone"
		c.Users = users
		c.NoLoginTimebox = true
		c.LockoutAttempts = attempts
		c.Limits = map[string]RateLimit{"account": {Attempts: 3, DecaySeconds: 60}, "login": {Attempts: 500, DecaySeconds: 60}}
	})
	ctx := f.db.Context(t.Context())
	password, err := f.hasher().Make("correct")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(ctx, "CREATE TABLE phone_members (id INTEGER PRIMARY KEY, phone INTEGER UNIQUE, password TEXT)"); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(ctx, "INSERT INTO phone_members (id, phone, password) VALUES (1, 5550100, ?)", password); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestLoginSpelling(t *testing.T) {
	t.Parallel()
	f := phoneFixture(t, phoneUsers[int64](), 0)
	login := func(phone, password string, status int) object {
		t.Helper()
		return f.call(t, status, "POST", "/auth/login", object{"phone": phone, "password": password}, "", "")
	}
	if login("5550100", "correct", 200)["access_token"] == nil {
		t.Fatal("missing token for stored spelling")
	}
	for range 3 {
		login("5550100", "wrong", 422)
	}
	login("5550100", "correct", 429)
	for _, alias := range []string{"05550100", "5550100.0", "+5550100"} {
		response := login(alias, "correct", 422)
		if response["access_token"] != nil || response["errors"].(object)["phone"].([]any)[0] != "These credentials do not match our records." {
			t.Errorf("wrong refusal for %q", alias)
		}
	}
}

func TestLoginSpellingLockout(t *testing.T) {
	t.Parallel()
	users := phoneUsers[int64]()
	f := phoneFixture(t, &users, 2)
	ctx := f.db.Context(t.Context())
	for _, status := range []int{422, 422, 423} {
		_, err := f.Attempt(ctx, "client", "05550100", "wrong")
		requireRefusal(t, err, status, "phone")
	}
	if _, err := users.ResolveSubject(ctx, "1"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("refusal provisioned host state", err)
	}
	key := (&request{Server: f.Server}).identifierSubject("05550100")
	if row, err := f.cfg.Lockouts.Find(ctx, key); err != nil || row.Attempts != 2 || row.Locked == nil {
		t.Fatal("alias counter was not locked", err)
	}
	if result, err := f.Attempt(ctx, "client", "5550100", "correct"); err != nil || result.Pair == nil {
		t.Fatal("canonical login was locked", err)
	}
}

type customPhoneProvider struct {
	auth.ModelUsers[phoneMember[int64]]
}
type customPhoneUsers struct{ HostUsers[phoneMember[int64]] }

func TestLoginSpellingProviders(t *testing.T) {
	t.Parallel()
	custom := phoneUsers[int64]()
	custom.Provider = customPhoneProvider{auth.ModelUsers[phoneMember[int64]]{Username: "phone"}}
	for _, tc := range []struct {
		name         string
		users        UserProvider
		acceptsAlias bool
	}{
		{"stringable", phoneUsers[printablePhone](), false},
		{"opaque", phoneUsers[opaquePhone](), true},
		{"custom Laravel provider", custom, true},
		{"custom Lukk provider", customPhoneUsers{phoneUsers[int64]()}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := phoneFixture(t, tc.users, 0)
			for _, value := range []string{"05550100", "5550100"} {
				result, err := f.Attempt(t.Context(), "client", value, "correct")
				if !tc.acceptsAlias && value == "05550100" {
					requireRefusal(t, err, 422, "phone")
				} else if err != nil || result.Pair == nil {
					t.Fatalf("login %q failed: %v", value, err)
				}
			}
		})
	}
}

func TestLoginSpellingAuthenticator(t *testing.T) {
	t.Parallel()
	users := phoneUsers[int64]()
	f := phoneFixture(t, users, 5)
	ctx := f.db.Context(t.Context())
	f.cfg.Hooks.AuthenticateUsing = func(context.Context, string, string) (int64, error) { return 0, nil }
	_, err := f.Attempt(ctx, "client", "05550100", "wrong")
	requireRefusal(t, err, 422, "phone")
	id, err := users.ResolveSubject(ctx, "1")
	if err != nil {
		t.Fatal(err)
	}
	key := LockoutSubject{UserID: id, Purpose: "login", Guard: f.GuardName()}
	if row, err := f.cfg.Lockouts.Find(ctx, key); err != nil || row.Attempts != 1 {
		t.Fatal("missing account counter for custom authenticator", err)
	}
	f.cfg.Hooks.AuthenticateUsing = nil
	f.cfg.Hooks.AuthenticateCredentials = func(context.Context, LoginCredentials) (int64, error) { return id, nil }
	if result, err := f.Attempt(ctx, "client", "05550100", "secret"); err != nil || result.Pair == nil {
		t.Fatal("denied custom alias", err)
	}
}

func TestLocalLoginSpelling(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { c.Identifier = "phone"; c.NoLoginTimebox = true })
	ctx := f.db.Context(t.Context())
	// Give the stock username column numeric affinity, as in the PHP fixture.
	for _, stmt := range []string{"ALTER TABLE lukk_users RENAME COLUMN username TO old_username", "ALTER TABLE lukk_users ADD COLUMN username INTEGER"} {
		if _, err := db.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	f.call(t, 200, "POST", "/auth/register", object{"name": "User", "phone": "5550100", "password": "password", "password_confirmation": "password"}, "", "")
	for _, provider := range []UserProvider{DatabaseUsers{}, &LaravelUsers{Provider: &auth.ModelUsers[models.User]{Username: "username"}}} {
		f.cfg.Users = provider
		_, err := f.Attempt(ctx, "client", "05550100", "password")
		requireRefusal(t, err, 422, "phone")
		if result, err := f.Attempt(ctx, "client", "5550100", "password"); err != nil || result.Pair == nil {
			t.Fatal("denied canonical login", err)
		}
	}
}

func TestLoginSpellingUnmappedColumn(t *testing.T) {
	t.Parallel()
	if !spelledAsStored(models.User{}, "unknown", "alias") || !spelledAsStored(models.User{}, "username", "alias") {
		t.Fatal("judged a missing or null identifier")
	}
}
