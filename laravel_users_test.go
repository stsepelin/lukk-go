//go:build integration

package lukk

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/auth"
	"go.laravel.com/db"
)

type hostUsers struct {
	auth.ModelUsers[models.User]
	suspended, denyLogin, denyReset, failUpdate bool
	updates                                     int
}

func (u *hostUsers) Find(ctx context.Context, id string) (*models.User, error) {
	if u.suspended {
		return nil, nil
	}
	return u.ModelUsers.Find(ctx, id)
}
func (u *hostUsers) FindForLogin(ctx context.Context, login string) (*models.User, error) {
	if u.denyLogin {
		return nil, nil
	}
	if login == "alias" {
		login = "user@example.com"
	}
	return u.ModelUsers.FindForLogin(ctx, login)
}
func (u *hostUsers) FindByEmail(ctx context.Context, email string) (*models.User, error) {
	if u.denyReset {
		return nil, nil
	}
	return u.ModelUsers.FindByEmail(ctx, email)
}
func (u *hostUsers) UpdatePassword(ctx context.Context, user *models.User, hash string) error {
	if !db.InTransaction(ctx) {
		return errors.New("password update outside transaction")
	}
	u.updates++
	if err := u.ModelUsers.UpdatePassword(ctx, user, hash); err != nil {
		return err
	}
	if u.failUpdate {
		return errors.New("refused password change")
	}
	return nil
}

func TestLaravelUsers(t *testing.T) {
	host := &hostUsers{}
	notifications := 0
	var link string
	f := setup(t, func(c *Config) {
		c.Users = LaravelUsers{Provider: host}
		c.LoginTimebox, c.ResetTimebox = time.Millisecond, time.Millisecond
		c.PasswordReset = true
		c.ResetURL = "https://test.example/reset"
		c.Notify = func(_ context.Context, _, _, target string) error { notifications++; link = target; return nil }
	})
	token, _ := f.register(t)
	checkLaravelUsers(t, f, host, token)
	host.denyReset = true
	f.call(t, 200, "POST", "/auth/forgot-password", creds(), "", "")
	if notifications != 0 {
		t.Fatal("host recovery policy bypassed")
	}
	host.denyReset = false
	f.call(t, 200, "POST", "/auth/forgot-password", creds(), "", "")
	if notifications != 1 {
		t.Fatal("host recovery policy ignored")
	}
	uri, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	in := PasswordReset{Email: "user@example.com", Token: uri.Query().Get("token"), Password: "changed-again", PasswordConfirmation: "changed-again"}
	ctx := t.Context()
	host.denyReset = true
	requireRefusal(t, f.ResetPassword(ctx, "caller", in), 422, "email")
	host.denyReset = false
	if err = f.ResetPassword(ctx, "caller", in); err != nil {
		t.Fatal(err)
	}
	requireRefusal(t, f.ResetPassword(ctx, "caller", in), 422, "email")
	if err = f.SendResetLink(ctx, "caller", "missing@example.com"); err != nil || notifications != 1 {
		t.Fatal("missing account was disclosed")
	}
	if err = f.SendResetLink(ctx, "caller", in.Email); err != nil || notifications != 2 {
		t.Fatal("direct notification failed", err)
	}
	f.call(t, 401, "GET", "/user", nil, token, "")
}

func checkLaravelUsers(t *testing.T, f *fixture, host *hostUsers, token string) {
	t.Helper()
	host.denyLogin = true
	f.call(t, 422, "POST", "/auth/login", creds(), "", "")
	host.denyLogin = false
	host.suspended = true
	f.call(t, 401, "GET", "/user", nil, token, "")
	f.call(t, 422, "POST", "/auth/login", creds(), "", "")
	host.suspended = false
	f.call(t, 200, "GET", "/user", nil, token, "")
	change := object{"current_password": "password", "password": "new-password", "password_confirmation": "new-password"}
	host.failUpdate = true
	f.call(t, 500, "POST", "/auth/password", change, token, "")
	host.failUpdate = false
	f.call(t, 200, "POST", "/auth/password", change, token, "")
	if host.updates != 2 {
		t.Fatal("password provider bypassed")
	}
	result, err := f.Attempt(t.Context(), "caller", "alias", "new-password")
	if err != nil || result.Pair == nil {
		t.Fatalf("alias login: %v", err)
	}
	f.call(t, 200, "GET", "/user", nil, result.Pair.AccessToken, "")
}

type failingDirectory struct {
	auth.ModelUsers[models.User]
	err error
}

func (d failingDirectory) Find(context.Context, string) (*models.User, error) { return nil, d.err }
func (d failingDirectory) FindForLogin(ctx context.Context, email string) (*models.User, error) {
	return nil, d.err
}

func TestLaravelProviderFailures(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	f.register(t)
	ctx := f.db.Context(t.Context())
	var missing LaravelUsers
	if _, err := missing.FindByID(ctx, 1); err == nil {
		t.Fatal("missing user provider")
	}
	if _, err := missing.FindByIdentifier(ctx, "email", "user@example.com"); err == nil {
		t.Fatal("missing login provider")
	}
	if _, err := missing.FindForReset(ctx, "user@example.com"); err == nil {
		t.Fatal("missing reset provider")
	}
	if err := missing.UpdatePassword(ctx, &models.User{}, "unused"); err == nil {
		t.Fatal("missing password provider")
	}
	offline := errors.New("provider offline")
	u := LaravelUsers{Provider: failingDirectory{err: offline}}
	if _, err := u.FindByID(ctx, 99); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("missing local row", err)
	}
	if _, err := u.FindByID(ctx, 1); !errors.Is(err, offline) {
		t.Fatal(err)
	}
	if _, err := u.FindByIdentifier(ctx, "email", "user@example.com"); !errors.Is(err, offline) {
		t.Fatal(err)
	}
	u.Provider = staleLoginDirectory{}
	err := db.Transaction(ctx, func(tx context.Context) error {
		_, err := u.FindByIdentifier(tx, "email", "user@example.com")
		return err
	})
	if !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("stale credential accepted", err)
	}
}

type staleLoginDirectory struct{ auth.ModelUsers[models.User] }

func (staleLoginDirectory) FindForLogin(ctx context.Context, email string) (*models.User, error) {
	return &models.User{ID: 1, Email: &email, Password: []byte("stale")}, nil
}

type incompletePasswordUsers struct {
	DatabaseUsers
	lookupErr error
	stale     bool
}

func (u incompletePasswordUsers) FindByID(ctx context.Context, id int64) (models.User, error) {
	if u.lookupErr != nil {
		return models.User{}, u.lookupErr
	}
	user, err := u.DatabaseUsers.FindByID(ctx, id)
	if u.stale {
		user.Password = []byte("changed")
	}
	return user, err
}
func (incompletePasswordUsers) UpdatePassword(context.Context, *models.User, string) error {
	return nil
}

func TestPasswordPersistenceRefusesStaleWrites(t *testing.T) {
	t.Parallel()
	offline := errors.New("credential store unavailable")
	var fault error
	d := failureDatabase(t, func(query string, _ []driver.NamedValue) error {
		if strings.HasPrefix(query, "UPDATE lukk_users SET password=") {
			return fault
		}
		return nil
	})
	s, err := NewWithDatabase(d, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	f := serveFixture(t, s)
	f.register(t)
	ctx := d.Context(t.Context())
	user, err := (DatabaseUsers{}).FindByID(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		users UserProvider
		fault error
		stale bool
		want  string
	}{
		{"provider lookup", incompletePasswordUsers{lookupErr: offline}, nil, false, offline.Error()},
		{"provider changed", incompletePasswordUsers{stale: true}, nil, false, "account changed"},
		{"provider no-op", incompletePasswordUsers{}, nil, false, "did not update password"},
		{"native write", DatabaseUsers{}, offline, false, offline.Error()},
		{"native row count", DatabaseUsers{}, unavailableCount{offline}, false, offline.Error()},
		{"native changed", DatabaseUsers{}, nil, true, "account changed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fault = tc.fault
			f.cfg.Users = tc.users
			q := request{Server: s, hashed: []byte("new")}
			err := q.withTransaction(ctx, func() error {
				q.a = &account{id: 1, password: user.Password}
				if tc.stale {
					q.a.password = []byte("prior")
				}
				return q.savePassword()
			})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatal("unexpected password write outcome", err)
			}
			after, err := (DatabaseUsers{}).FindByID(ctx, 1)
			if err != nil || !bytes.Equal(after.Password, user.Password) {
				t.Fatal("failed update committed", err)
			}
		})
	}
}

func TestLaravelLoginCandidateEdges(t *testing.T) {
	x, y := "ada", "ada"
	if sameUsername(nil, &x) || sameUsername(&x, nil) || !sameUsername(&x, &y) {
		t.Fatal("missing or equal usernames mishandled")
	}
	f := setup(t, nil)
	ctx := f.db.Context(t.Context())
	directory := LaravelUsers{Provider: &hostUsers{}}
	if _, err := directory.lookup(ctx, "ada", func(context.Context, string) (*models.User, error) { return &models.User{}, nil }); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("zero ID accepted", err)
	}
	f.register(t)
	tx, err := f.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	ctx = tx.Context(ctx)
	if _, err := directory.lookup(ctx, "ada", func(ctx context.Context, _ string) (*models.User, error) {
		u, err := directory.FindByID(ctx, 1)
		u.Username = &x
		return &u, err
	}); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("stale username accepted", err)
	}
}
