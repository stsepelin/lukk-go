//go:build integration

package lukk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stsepelin/lukk-go/models"
)

// Feature/LoginTest.php:878,903. An app can authenticate a synthetic field
// that does not name a stored column. A refusal needs no lookup either.
type syntheticLoginUsers struct{ DatabaseUsers }

func (syntheticLoginUsers) FindByIdentifier(context.Context, string, string) (models.User, error) {
	return models.User{}, errors.New("synthetic identifier used as a column")
}

// Feature/LoginTest.php:1153,1166. Form input can contain legacy bytes.
// Only the identifier reaches SQL as text.
func TestLoginFormByteBoundaries(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { c.NoLoginTimebox = true })
	f.register(t)
	submit := func(email, password string) *httptest.ResponseRecorder {
		form := url.Values{"email": {email}, "password": {password}}
		req := httptest.NewRequest("POST", "/auth/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res := httptest.NewRecorder()
		f.h.ServeHTTP(res, req)
		return res
	}
	f.cfg.Users = syntheticLoginUsers{}
	refusal := submit("\xff@example.com", "password")
	var problem struct{ Errors map[string][]string }
	if refusal.Code != 422 || json.Unmarshal(refusal.Body.Bytes(), &problem) != nil || len(problem.Errors["email"]) == 0 {
		t.Fatal("invalid identifier should fail before lookup", refusal.Code)
	}
	f.cfg.Users = DatabaseUsers{}
	const legacy = "\xe9t\xe9"
	if _, err := f.db.Exec(t.Context(), "UPDATE lukk_users SET password=? WHERE id=1", []byte(bcryptForLogin(t, legacy, 4))); err != nil {
		t.Fatal(err)
	}
	login := submit("user@example.com", legacy)
	var pair TokenPair
	if login.Code != 200 || json.Unmarshal(login.Body.Bytes(), &pair) != nil || pair.AccessToken == "" {
		t.Fatal("form login changed the raw password", login.Code)
	}
}

func TestRefusedCustomLoginSkipsColumnLookup(t *testing.T) {
	for _, name := range []string{"credentials", "identifier"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := setup(t, func(c *Config) { c.NoLoginTimebox = true })
			f.register(t)
			f.cfg.Users = syntheticLoginUsers{}
			f.cfg.Identifier = "login"
			var subject int64
			if name == "credentials" {
				f.cfg.Hooks.AuthenticateCredentials = func(context.Context, LoginCredentials) (int64, error) { return subject, nil }
			} else {
				f.cfg.Hooks.AuthenticateUsing = func(context.Context, string, string) (int64, error) { return subject, nil }
			}
			in := object{"login": "user@example.com", "password": "password"}
			f.call(t, 422, "POST", "/auth/login", in, "", "")
			subject = 1
			f.call(t, 200, "POST", "/auth/login", in, "", "")
		})
	}
}

// A failed write is recoverable only while the same checked credential
// remains available under the account lock.
type unavailableUpgradeUser struct{ DatabaseUsers }

func (unavailableUpgradeUser) FindByID(context.Context, int64) (models.User, error) {
	return models.User{}, errors.New("account unavailable")
}

func TestLoginUpgradeWriteFailure(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { c.NoLoginTimebox = true })
	f.register(t)
	ctx := f.db.Context(t.Context())
	before, err := f.cfg.Users.FindByID(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	f.cfg.PasswordCost = 5
	if _, err := f.db.Exec(ctx, "CREATE TRIGGER reject_upgrade BEFORE UPDATE OF password ON lukk_users BEGIN SELECT RAISE(ABORT, 'no upgrade'); END"); err != nil {
		t.Fatal(err)
	}
	f.call(t, 200, "POST", "/auth/login", creds(), "", "")
	after, err := f.cfg.Users.FindByID(ctx, 1)
	if err != nil || !bytes.Equal(before.Password, after.Password) {
		t.Fatal("failed upgrade changed the stored hash", err)
	}
	f.cfg.Users = unavailableUpgradeUser{}
	f.call(t, 500, "POST", "/auth/login", creds(), "", "")
	f.cfg.Users = incompletePasswordUsers{}
	f.call(t, 500, "POST", "/auth/login", creds(), "", "")
	f.cfg.Users = DatabaseUsers{}
	if _, err := f.db.Exec(ctx, "DROP TRIGGER reject_upgrade"); err != nil {
		t.Fatal(err)
	}
	f.call(t, 200, "POST", "/auth/login", creds(), "", "")
	retried, err := f.cfg.Users.FindByID(ctx, 1)
	if err != nil || f.hasher().NeedsRehash(string(retried.Password)) {
		t.Fatal("next login did not retry the upgrade", err)
	}
}
