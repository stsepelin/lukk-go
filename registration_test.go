//go:build integration

package lukk

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/db"
	"go.laravel.com/db/mysql"
	"go.laravel.com/model"
	"go.laravel.com/validation"
)

// Use a real WAL snapshot to test connection selection without requiring a
// MariaDB server. TestDatabaseEngines covers the actual InnoDB conflict.
type registrationSnapshotDriver struct {
	db.Driver
	path string
}

func (d registrationSnapshotDriver) Open(db.Config) (*sql.DB, db.Dialect, error) {
	pool, err := sql.Open("sqlite", d.path+"?_pragma=journal_mode(WAL)")
	return pool, db.MariaDB, err
}

func TestRegistrationProbePreservesCallerSnapshot(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	driver := registrationSnapshotDriver{mysql.Driver, filepath.Join(t.TempDir(), "registration.db")}
	d, err := db.Open(db.Config{URL: "mariadb://localhost/test"}, driver)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.Exec(ctx, "CREATE TABLE lukk_users (email TEXT UNIQUE)"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(ctx, "INSERT INTO lukk_users (email) VALUES (?)", "existing@example.com"); err != nil {
		t.Fatal(err)
	}
	tx, err := d.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	const email = "other@example.com"
	query := model.Query[models.User]().Where("email", "=", email)
	caller := tx.Context(ctx)
	if found, err := query.Exists(caller); err != nil || found {
		t.Fatal("unexpected initial snapshot", err)
	}
	if _, err := d.Exec(ctx, "INSERT INTO lukk_users (email) VALUES (?)", email); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(ctx, "DELETE FROM lukk_users WHERE email = ?", "existing@example.com"); err != nil {
		t.Fatal(err)
	}
	if found, err := registrationExists(caller, model.Query[models.User]().Where("email", "=", "existing@example.com")); err != nil || !found {
		t.Fatal("ignored existing snapshot row", err)
	}
	if found, err := registrationExists(caller, query); err != nil || !found {
		t.Fatal("missed committed registration", err)
	}
	if found, err := query.Exists(caller); err != nil || found {
		t.Fatal("probe changed the caller's snapshot", err)
	}
}

func TestRegistrationPolicyRefusals(t *testing.T) {
	t.Parallel()
	broken := errors.New("policy offline")
	for _, tc := range []struct {
		name, field string
		change      func(RegistrationInput) (object, error)
	}{
		{"missing selection", "", func(RegistrationInput) (object, error) { return nil, nil }},
		{"rewritten password", "", func(in RegistrationInput) (object, error) { in.Fields["password"] = "changed"; return in.Fields, nil }},
		{"invalid name", "name", func(in RegistrationInput) (object, error) { delete(in.Fields, "name"); return in.Fields, nil }},
		{"bad identifier", "email", func(in RegistrationInput) (object, error) { in.Fields["email"] = "a\x00b"; return in.Fields, nil }},
		{"bad email", "email", func(in RegistrationInput) (object, error) { in.Fields["email"] = "example"; return in.Fields, nil }},
		{"missing password", "password", func(in RegistrationInput) (object, error) { delete(in.Fields, "password"); return in.Fields, nil }},
		{"stored refusal", "password", func(in RegistrationInput) (object, error) {
			if in.CheckingStoredPassword {
				return nil, &AuthError{Status: 422, Fields: fieldErrors{"password": "too short"}}
			}
			return in.Fields, nil
		}},
		{"stored outage", "", func(in RegistrationInput) (object, error) {
			if in.CheckingStoredPassword {
				return nil, broken
			}
			return in.Fields, nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t, func(c *Config) {
				c.Hooks.RegistrationRules = func(_ context.Context, in RegistrationInput) (object, error) { return tc.change(in) }
			})
			result, err := f.Register(t.Context(), "client", Registration{Email: "me@example.com", Name: "User", Password: "Ｐassword"})
			if err == nil || result.Pair != nil {
				t.Fatal("unvalidated registration")
			}
			if tc.field != "" {
				requireRefusal(t, err, 422, tc.field)
			} else if tc.name == "stored outage" && !errors.Is(err, broken) {
				t.Fatal(err)
			}
		})
	}
	f := setup(t, func(c *Config) {
		c.Hooks.RegistrationRules = func(context.Context, RegistrationInput) (object, error) { return nil, broken }
	})
	_, err := f.Register(t.Context(), "client", Registration{Password: "bad\x00password"})
	if !errors.Is(err, broken) {
		t.Fatal("policy outage hidden by validation", err)
	}
}

func TestRegistrationCreatorRollback(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f, fault := faultFixture(t, func(c *Config) {
		c.Hooks.RegisterUsing = func(ctx context.Context, u *models.User, _ object) error { return model.Create(ctx, u) }
	})
	signup := func() error {
		_, err := f.Register(ctx, "client", Registration{Name: "User", Email: "me@example.com", Password: "password", PasswordConfirmation: "password"})
		return err
	}
	fault.retry(t, "custom registration", signup)
	f.cfg.Hooks.RegisterUsing = func(ctx context.Context, u *models.User, _ object) error {
		_, err := f.db.Within(ctx).Exec(ctx, "INSERT INTO lukk_users(id,handle,password) VALUES(0,?,?)", u.Handle, u.Password)
		return err
	}
	if err := signup(); err == nil || !strings.Contains(err.Error(), "persist a new user") {
		t.Fatal("zero ID accepted", err)
	}
}

func TestValidationOrdering(t *testing.T) {
	t.Parallel()
	if ValidationError(nil) != nil || ValidationError(validation.Errors{{Field: "email"}}) != nil {
		t.Fatal("empty errors created a refusal")
	}
	f := setup(t, nil)
	f.register(t)
	_, err := f.Register(t.Context(), "client", Registration{Email: "user@example.com", Password: "short"})
	refusal := requireRefusal(t, err, 422, "email")
	if refusal.Validation[0].Field != "name" || refusal.Validation[1].Field != "email" || !strings.HasPrefix(refusal.Error(), "The name field is required.") {
		t.Fatal("validation order", refusal)
	}
	f.cfg.Identifier = "username"
	_, err = f.Register(t.Context(), "client", Registration{Name: "User", Username: "bad\x00name"})
	requireRefusal(t, err, 422, "username")
	for _, input := range []any{123, strings.Repeat("x", 256), "bad\x00password"} {
		q := request{Server: f.Server, body: object{"password": input, "password_confirmation": input}}
		if len(mustPasswordErrors(t, &q, "reset").Messages("password")) == 0 {
			t.Fatal("invalid reset password accepted")
		}
	}
	q := request{Server: f.Server, body: object{"credential": object{"id": "\xff"}}}
	if len(q.validateCredential(false).Messages("credential.id")) == 0 || identifierCharacters("\xff") || !identifierCharacters("a\u200cb\u200dc\u20e3") {
		t.Fatal("incorrect identifier validation")
	}
}

func TestRegistrationConflict(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	f.register(t)
	checkRegistrationConflict(t, f)
}

// The PHP register action translates a unique violation only when the
// login identifier really is taken. Other unique indexes belong to the host.
func checkRegistrationConflict(t *testing.T, f *fixture) {
	t.Helper()
	ctx := t.Context()
	var handle string
	if err := f.row(ctx, "SELECT handle FROM lukk_users WHERE id=1").Scan(&handle); err != nil {
		t.Fatal(err)
	}
	previous := f.cfg.Hooks.RegisterUsing
	defer func() { f.cfg.Hooks.RegisterUsing = previous }()
	f.cfg.Hooks.RegisterUsing = func(ctx context.Context, u *models.User, _ object) error {
		u.Handle = handle
		return model.Create(ctx, u)
	}
	input := Registration{Name: "Other", Email: "unused@example.com", Password: "password", PasswordConfirmation: "password"}
	result, err := f.Register(ctx, "client", input)
	if !db.IsUniqueViolation(err) || result.Pair != nil {
		t.Fatalf("unrelated unique violation became %v", err)
	}
	f.cfg.Hooks.RegisterUsing = previous
	input.Email = "user@example.com"
	_, err = f.Register(ctx, "client", input)
	requireRefusal(t, err, 422, "email")
}

// Establish a snapshot, then commit a competing change on a second connection.
// PostgreSQL's repeatable read cannot see a new row even with a locking read.
func checkRegistrationIsolation(t *testing.T, d *db.DB) {
	t.Helper()
	s, err := NewWithDatabase(d, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []registrationRace{
		{"new-winner", false, false},
		{"renamed-winner", true, true},
		{"late-winner", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exerciseRegistrationRace(t, d, s, tc)
		})
	}
}

type registrationRace struct {
	name                string
	visible, repeatable bool
}

// Return the original registration error for comparison with PHP only
// after proving the caller can still write and finish its transaction.
func exerciseRegistrationRace(t *testing.T, d *db.DB, s *Server, tc registrationRace) (bool, error) {
	t.Helper()
	ctx := t.Context()
	email := tc.name + "@example.com"
	insert := func(conn *db.DB, address string) {
		t.Helper()
		if _, err := conn.Exec(ctx, "INSERT INTO lukk_users(name,email,password,handle) VALUES(?,?,?,?)", "First", address, []byte("x"), secret()); err != nil {
			t.Fatal(err)
		}
	}
	if tc.visible {
		insert(d, email)
	}
	tx, err := d.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if tc.repeatable && d.Dialect() == db.Postgres {
		if _, err = tx.Exec(ctx, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"); err != nil {
			t.Fatal(err)
		}
	}
	exists := func(conn *db.DB, address string) bool {
		t.Helper()
		ok, err := model.Query[models.User]().Where("email", "=", address).Exists(conn.Context(ctx))
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if exists(tx, email) != tc.visible {
		t.Fatal("unexpected initial snapshot")
	}
	if tc.visible {
		if _, err = d.Exec(ctx, "UPDATE lukk_users SET name=? WHERE email=?", "Renamed", email); err != nil {
			t.Fatal(err)
		}
	} else {
		insert(d, email)
	}
	result, conflict := s.Register(tx.Context(ctx), "192.0.2.7", Registration{Name: "Second", Email: email, Password: "password", PasswordConfirmation: "password"})
	callerOpen := tx.InTransaction()
	if result.Registered || result.Pair != nil {
		t.Fatal("duplicate account accepted")
	}
	hidden := d.Dialect() == db.Postgres && tc.repeatable && !tc.visible
	if hidden {
		if !db.IsUniqueViolation(conflict) {
			t.Fatalf("invisible winner should preserve the insert error: %v", conflict)
		}
	} else if refusal := requireRefusal(t, conflict, 422, "email"); len(refusal.Fields) != 1 || refusal.Fields["email"] != taken("email") {
		t.Fatalf("unexpected validation errors: %v", refusal.Fields)
	}
	other := "other-" + email
	insert(tx, other)
	if !exists(tx, other) {
		t.Fatal("caller lost its transaction")
	}
	if hidden {
		err = tx.Rollback(ctx)
	} else {
		err = tx.Commit(ctx)
	}
	if err != nil {
		t.Fatal(err)
	}
	if !exists(d, email) || exists(d, other) == hidden {
		t.Fatal("unexpected rows after caller finished")
	}
	return callerOpen, conflict
}

func TestRegistrationCallerTransaction(t *testing.T) {
	t.Parallel()
	var notices []string
	f := setup(t, func(c *Config) {
		c.EmailVerification = true
		c.AuthURL = c.Issuer + "/auth"
		c.URLKey = secret()
		c.Notify = func(ctx context.Context, address, kind, _ string) error {
			if db.InTransaction(ctx) || kind != "verify" {
				t.Error("verification ran inside the transaction or with the wrong kind")
			}
			notices = append(notices, address)
			return nil
		}
	})
	ctx := f.db.Context(t.Context())
	stop := errors.New("caller rollback")
	input := Registration{Name: "New User", Email: "nested@example.com", Password: "password", PasswordConfirmation: "password"}
	for _, finish := range []error{stop, nil} {
		err := db.Transaction(ctx, func(tx context.Context) error {
			result, err := f.Register(tx, "client", input)
			if err != nil || !result.Registered || result.Pair == nil {
				t.Fatalf("registration failed: %v", err)
			}
			if len(notices) != 0 {
				t.Fatal("mail before outer commit")
			}
			_, err = f.Register(tx, "client", input)
			requireRefusal(t, err, 422, "email")
			if _, err = f.cfg.Users.FindByIdentifier(tx, "email", input.Email); err != nil {
				t.Fatal("caller lost its own insert", err)
			}
			return finish
		})
		if !errors.Is(err, finish) {
			t.Fatal(err)
		}
		for _, table := range []string{"lukk_users", "lukk_families", "lukk_tokens"} {
			count, err := db.Table(table).Count(ctx)
			if err != nil || finish == stop && count != 0 || finish == nil && count != 1 {
				t.Fatalf("%s after transaction: %d, %v", table, count, err)
			}
		}
		if finish == stop && len(notices) != 0 {
			t.Fatal("mail escaped rollback")
		}
	}
	if len(notices) != 1 || notices[0] != input.Email {
		t.Fatal("expected one notice on commit", notices)
	}
}

func TestRegistrationProviderConflicts(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	f.register(t)
	input := Registration{Name: "User", Email: "user@example.com", Password: "password", PasswordConfirmation: "password"}
	for _, tc := range []struct {
		provider UserProvider
		visible  bool
	}{
		{mappedUsers{subject: "member"}, true},
		{LaravelUsers{Provider: &hostUsers{}}, true},
		{LaravelUsers{Provider: &hostUsers{denyLogin: true}}, false},
		{LaravelUsers{}, false},
	} {
		f.cfg.Users = tc.provider
		_, err := f.Register(t.Context(), "client", input)
		if tc.visible {
			requireRefusal(t, err, 422, "email")
		} else if !db.IsUniqueViolation(err) {
			t.Fatalf("unconfirmed owner masked insert error: %v", err)
		}
	}
}

func TestRegistrationHostConflictDoesNotProvisionState(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { c.Users = memberUsers() })
	ctx := f.db.Context(t.Context())
	createHostTables(t, ctx)
	existing := hostMember{Name: "Existing", Email: "host@example.com", Password: "x"}
	if err := model.Create(ctx, &existing); err != nil {
		t.Fatal(err)
	}
	input := Registration{Name: "User", Email: existing.Email, Password: "password", PasswordConfirmation: "password"}
	_, err := f.Register(ctx, "client", input)
	requireRefusal(t, err, 422, "email")
	if count, err := model.Query[models.User]().Count(ctx); err != nil || count != 0 {
		t.Fatal("failed registration provisioned local state", count, err)
	}
}

func TestRegistrationConflictMessage(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	f.cfg.LowercaseIdentifiers = true
	f.register(t)
	input := Registration{Email: "User@example.com", Password: "password", PasswordConfirmation: "password"}
	f.cfg.Hooks.RegistrationConflict = func(_ context.Context, field, value string) string {
		return field + " already registered as " + value
	}
	for _, name := range []string{"", "Second"} {
		input.Name = name
		_, err := f.Register(t.Context(), "client", input)
		if got := requireRefusal(t, err, 422, "email").Fields["email"]; got != "email already registered as User@example.com" {
			t.Errorf("conflict with name %q: %q", name, got)
		}
	}
	f.cfg.Hooks.RegistrationConflict = func(context.Context, string, string) string { return "" }
	_, err := f.Register(t.Context(), "client", input)
	if got := requireRefusal(t, err, 422, "email").Fields["email"]; got != taken("email") {
		t.Error(got)
	}
}

func TestUsernameRegistrationChecksOptionalEmail(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) {
		c.Identifier = "username"
		c.Hooks.RegistrationRules = func(_ context.Context, in RegistrationInput) (object, error) { return in.Fields, nil }
	})
	input := Registration{Name: "User", Username: "user", Email: "bad", Password: "password"}
	_, err := f.Register(t.Context(), "client", input)
	requireRefusal(t, err, 422, "email")
	input.Email = ""
	if _, err = f.Register(t.Context(), "client", input); err != nil {
		t.Fatal(err)
	}
}

func TestReplacementPolicyStorageLimits(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	calls := 0
	f.cfg.Identifier = "username"
	f.cfg.Hooks.RegistrationRules = func(_ context.Context, in RegistrationInput) (object, error) { calls++; return in.Fields, nil }
	id := strings.Repeat("ü", 255)
	q := request{Server: f.Server, body: object{"name": id, "username": id, "password": strings.Repeat("p", 72)}}
	check := func(field, reason string) {
		t.Helper()
		calls = 0
		err := q.applyRegistrationRules(t.Context())
		var refusal *AuthError
		if field == "" {
			if err != nil {
				t.Fatal(err)
			}
		} else if !errors.As(err, &refusal) || !strings.Contains(refusal.Fields[field], reason) {
			t.Fatalf("expected %s error containing %q, got %#v", field, reason, err)
		}
		if calls != 1 {
			t.Fatalf("unchanged password validated %d times", calls)
		}
	}
	check("", "")
	q.body["username"] = ""
	check("username", "identifier")
	q.body["username"] = id
	f.cfg.EmailVerification = true
	check("email", "invalid")
	f.cfg.EmailVerification = false
	f.cfg.PasswordReset = true
	check("email", "invalid")
	f.cfg.PasswordReset = false
	q.body["password"] = ""
	check("password", "72 bytes")
	f.cfg.PasswordDriver = "argon2id"
	check("password", "255 characters")
	f.cfg.Hooks.RegisterUsing = func(context.Context, *models.User, object) error { return nil }
	check("", "")
}

func TestRegistrationFieldLimits(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	f.cfg.Hooks.RegisterUsing = func(context.Context, *models.User, object) error { return nil }
	p := strings.Repeat("a", 255)
	q := request{Server: f.Server, body: object{"name": true, "email": p, "password": p, "password_confirmation": p}}
	for _, over := range []bool{false, true} {
		fields, err := q.passwordErrors(t.Context(), "register")
		if err != nil || len(fields.Messages("name")) == 0 {
			t.Fatalf("supplied name validation: %v, %v", fields, err)
		}
		for _, key := range []string{"email", "password"} {
			if strings.Contains(strings.Join(fields.Messages(key), " "), "255 characters") != over {
				t.Fatalf("%s over=%v: %v", key, over, fields.Messages(key))
			}
			q.body[key] = p + "b"
		}
	}
}

func TestLoginDecayFallback(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	f.cfg.Limits = map[string]RateLimit{"login": {DecaySeconds: 7}, "ip": {DecaySeconds: 3}}
	q := request{Server: f.Server}
	for key, want := range map[string]int64{"ip:x": 3, "account:x": 7, "other:x": 60} {
		if _, got := q.rate(key, 1); got != want {
			t.Errorf("%s decay %d, want %d", key, got, want)
		}
	}
}
