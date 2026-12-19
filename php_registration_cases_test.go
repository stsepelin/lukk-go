//go:build integration && conformance

package lukk

import (
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"strings"
	"testing"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/db"
	"go.laravel.com/model"
)

func replayRegistrationConflict(t *testing.T, raw json.RawMessage) any {
	in := probeRead[struct{ Mode, Email, Message, Attribute string }](t, raw)
	lookups := 0
	d := failureDatabase(t, func(query string, args []driver.NamedValue) error {
		query = strings.ToLower(query)
		if strings.HasPrefix(query, "select 1 from") && strings.Contains(query, "lukk_users") {
			lookups++
			switch {
			case lookups == 1 && in.Mode == "winner":
				// The first read sees the snapshot before the winner committed.
				for i, arg := range args {
					if arg.Value == in.Email {
						args[i].Value = "absent@example.com"
					}
				}
			case lookups == 2 && in.Mode == "denied":
				return errors.New("locking read denied")
			}
		}
		return nil
	})
	cfg := testConfig()
	cfg.RegisterOnly = true
	if in.Attribute != "validation.attributes.email" {
		cfg.Hooks.RegistrationConflict = func(_ context.Context, field, value string) string {
			return strings.NewReplacer(":attribute", in.Attribute, ":input", value).Replace(in.Message)
		}
	}
	s, err := NewWithDatabase(d, cfg)
	if err != nil {
		t.Fatal(err)
	}
	input := Registration{Name: "First", Email: in.Email, Password: "password", PasswordConfirmation: "password"}
	unrelated := in.Mode == "unrelated" || in.Mode == "denied"
	if unrelated {
		input.Email = "other@example.com"
	}
	if _, err := s.Register(t.Context(), "client", input); err != nil {
		t.Fatal(err)
	}
	if unrelated {
		var handle string
		if err := s.row(t.Context(), "SELECT handle FROM lukk_users").Scan(&handle); err != nil {
			t.Fatal(err)
		}
		s.cfg.Hooks.RegisterUsing = func(ctx context.Context, u *models.User, _ object) error {
			u.Handle = handle
			return model.Create(ctx, u)
		}
	}
	input.Email, input.Name = in.Email, "Second"
	lookups = 0
	var outcome []any
	err = db.Transaction(d.Context(t.Context()), func(ctx context.Context) error {
		result, err := s.Register(ctx, "client", input)
		if result.Pair != nil || result.Registered {
			t.Fatal("duplicate account accepted")
		}
		var refusal *AuthError
		var response []any
		switch {
		case errors.As(err, &refusal):
			response = []any{refusal.Status, maps.Collect(refusal.Validation.All())}
		case db.IsUniqueViolation(err):
			response = []any{"unique"}
		default:
			t.Fatalf("unexpected registration result: %v", err)
		}
		want := 2
		if in.Mode == "duplicate" {
			want = 1
		}
		if lookups != want {
			t.Fatalf("%s: got %d existence queries, want %d", in.Mode, lookups, want)
		}
		var count int
		tx := d.Within(ctx)
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM lukk_users WHERE email = ?", in.Email).Scan(&count); err != nil {
			return err
		}
		outcome = []any{response, count, tx.InTransaction()}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return outcome
}

// Use only the disposable PostgreSQL instance created by compare-cases.sh.
func replayRegistrationRace(t *testing.T, raw json.RawMessage) any {
	t.Helper()
	if os.Getenv("LUKK_REPLAY_POSTGRES") != "1" {
		t.Fatal("missing disposable replay database")
	}
	in := probeRead[struct{ Caller, Repeatable, Visible bool }](t, raw)
	d, err := Connect("postgres://lukk:lukk@127.0.0.1:55432/lukk_replay?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := t.Context()
	if err = MigrateDatabase(ctx, d); err != nil {
		t.Fatal(err)
	}
	s, err := NewWithDatabase(d, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	var conflict error
	var preserved bool
	if in.Caller {
		name := "new-winner"
		if in.Visible {
			name = "renamed-winner"
		} else if in.Repeatable {
			name = "late-winner"
		}
		preserved, conflict = exerciseRegistrationRace(t, d, s, registrationRace{name, in.Visible, in.Repeatable})
	} else {
		// Isolate this unique index from the other fixtures sharing the DB.
		if _, err = d.Exec(ctx, "CREATE UNIQUE INDEX fixture_name ON lukk_users(name) WHERE name='Taken'"); err != nil {
			t.Fatal(err)
		}
		if _, err = d.Exec(ctx, "INSERT INTO lukk_users(name,email,password,handle) VALUES(?,?,?,?)", "Taken", "existing@example.com", []byte("x"), secret()); err != nil {
			t.Fatal(err)
		}
		result, err := s.Register(ctx, "client", Registration{Name: "Taken", Email: "other-constraint@example.com", Password: "password", PasswordConfirmation: "password"})
		if result.Registered || result.Pair != nil || !db.IsUniqueViolation(err) {
			t.Fatalf("unrelated registration constraint: %v", err)
		}
		preserved, conflict = !d.InTransaction(), err
	}
	outcome := []any{"unique"}
	var refusal *AuthError
	if errors.As(conflict, &refusal) {
		outcome = []any{refusal.Status, maps.Collect(refusal.Validation.All())}
	}
	return []any{outcome, preserved}
}
