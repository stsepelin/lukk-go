//go:build integration

package lukk

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/stsepelin/lukk-go/models"
	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/queue"
)

type changeNotice struct{ Change Event }

func (j changeNotice) Handle(ctx context.Context) error {
	_, err := model.Find[models.User](ctx, j.Change.UserID)
	return err
}

// Exercise the database queue's actual serializer and stored payload, not a
// substitute struct containing a copy of the account.
func TestQueuedAuthenticationEvents(t *testing.T) {
	queuedAuthenticationEvents(t)
}

type queuedIdentity struct {
	restored, private bool
}

func queuedAuthenticationEvents(t *testing.T) map[EventKind]queuedIdentity {
	t.Helper()
	observed := make(map[EventKind]queuedIdentity)
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	cfg.Queue.Default = "database"
	c := testConfig()
	c.TwoFactor = true
	keyConfig(&c)
	client := laraveltest.New(t, laravel.Options{
		Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: c}},
		Jobs: []any{changeNotice{}},
		Listeners: []laravel.Listener{laravel.Listen(func(ctx context.Context, e Event) error {
			_, err := queue.Dispatch(ctx, changeNotice{e})
			return err
		})},
	})
	ctx := client.Context()
	if err := MigrateDatabase(ctx, db.From(ctx)); err != nil {
		t.Fatal(err)
	}
	if err := queue.CreateTables(ctx); err != nil {
		t.Fatal(err)
	}
	s := From(ctx)
	now := s.now()
	s.now = func() time.Time { return now }
	pair := client.PostJSON("/auth/register", creds()).AssertOK().JSON[TokenPair]()
	if err := s.ChangePassword(ctx, "client", pair.AccessToken, PasswordChange{"password", "new-secret", "new-secret"}); err != nil {
		t.Fatal(err)
	}
	enrolled, err := s.EnableTwoFactor(ctx, "1")
	if err != nil {
		t.Fatal(err)
	}
	user, err := model.Find[models.User](ctx, 1)
	if err != nil || len(user.TOTP) == 0 || len(user.Password) == 0 {
		t.Fatal("missing user credentials", err)
	}
	secrets := []string{pair.AccessToken, pair.RefreshToken, "new-secret", string(user.Password), base64.StdEncoding.EncodeToString(user.Password), base64.StdEncoding.EncodeToString(user.TOTP), enrolled.URI}
	secrets = append(secrets, enrolled.RecoveryCodes...)
	seed, err := s.TwoFactorSecret(ctx, "1")
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(seed, now)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.ConfirmTwoFactor(ctx, "1", "client", code); err != nil {
		t.Fatal(err)
	}
	codes, err := s.RegenerateRecoveryCodes(ctx, "1")
	if err != nil {
		t.Fatal(err)
	}
	secrets = append(secrets, codes...)
	secrets = append(secrets, seed)
	login, err := s.Attempt(ctx, "client", "user@example.com", "new-secret")
	if err != nil || login.ChallengeToken == "" {
		t.Fatal("missing challenge", err)
	}
	if _, err = s.CompleteChallenge(ctx, "client", Challenge{Token: login.ChallengeToken, RecoveryCode: codes[0]}); err != nil {
		t.Fatal(err)
	}
	if removed, err := s.DisableTwoFactor(ctx, "1", ""); err != nil || !removed {
		t.Fatal("remove factor", err)
	}
	login, err = s.Attempt(ctx, "client", "user@example.com", "new-secret")
	if err != nil || login.Pair == nil {
		t.Fatal("login after removal", err)
	}
	access := login.Pair.AccessToken
	proof, err := s.ConfirmPassword(ctx, "client", access, "new-secret")
	if err != nil {
		t.Fatal(err)
	}
	opts, err := s.StartPasskeyRegistration(ctx, access, proof)
	if err != nil {
		t.Fatal(err)
	}
	key := authenticatorFor(t, []byte(user.Handle), "queue-key")
	if err = s.FinishPasskeyRegistration(ctx, access, proof, "desk", key.wire(t, opts.Challenge, true)); err != nil {
		t.Fatal(err)
	}
	id := base64.RawURLEncoding.EncodeToString(key.id)
	if err = s.DeletePasskey(ctx, access, proof, id); err != nil {
		t.Fatal(err)
	}
	secrets = append(secrets, access, proof, login.Pair.RefreshToken)
	pending := map[EventKind]bool{
		PasswordChanged: true, TwoFactorAuthenticationConfirmed: true, TwoFactorAuthenticationDisabled: true,
		RecoveryCodesGenerated: true, RecoveryCodeUsed: true, PasskeyRegistered: true, PasskeyDeleted: true,
	}
	rows, err := db.Select[string](ctx, "SELECT payload FROM jobs")
	if err != nil {
		t.Fatal(err)
	}
	for _, payload := range rows {
		private := true
		for _, value := range secrets {
			if value != "" && strings.Contains(payload, value) {
				private = false
				break
			}
		}
		var job struct{ Data changeNotice }
		if err := json.Unmarshal([]byte(payload), &job); err != nil {
			t.Fatal(err)
		}
		change := job.Data.Change
		if !pending[change.Kind] {
			t.Fatalf("unexpected or repeated queued event %s", change.Kind)
		}
		if change.Kind == RecoveryCodeUsed && change.Remaining != len(codes)-1 {
			t.Fatal("incorrect queued recovery count", change.Remaining)
		}
		if (change.Kind == PasskeyRegistered || change.Kind == PasskeyDeleted) && change.CredentialID != id {
			t.Fatal("incorrect queued credential ID")
		}
		if change.Guard != s.GuardName() || change.UserID != user.ID {
			t.Fatalf("missing queued identity for %s", change.Kind)
		}
		restored := change.UserID == user.ID && job.Data.Handle(ctx) == nil
		observed[change.Kind] = queuedIdentity{restored, private}
		if !private || !restored {
			t.Errorf("%s: failed to restore queued identity safely", change.Kind)
		}
		delete(pending, change.Kind)
	}
	if len(pending) > 0 {
		t.Fatalf("missing queued events %v", pending)
	}
	return observed
}
