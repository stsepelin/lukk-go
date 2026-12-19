//go:build integration

package lukk

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/db"
)

type mappedUsers struct {
	DatabaseUsers
	subject string
}

func (u mappedUsers) Subject(_ context.Context, id int64) (string, error) {
	if id != 1 {
		return "", sql.ErrNoRows
	}
	return u.subject, nil
}
func (u mappedUsers) ResolveSubject(_ context.Context, subject string) (int64, error) {
	// Simulate a case-insensitive backing store. Only the canonical spelling may authorize.
	if strings.EqualFold(u.subject, subject) {
		return 1, nil
	}
	return 0, sql.ErrNoRows
}

func TestPublicSubjects(t *testing.T) {
	for _, subject := range []string{"d052e53b-46c9-430f-adcb-00bd58b0093c", "01J7ZY8JT8BZ5GRT0G6XC598F2", "-5", "0"} {
		t.Run(subject, func(t *testing.T) {
			var link string
			ctx := t.Context()
			f := setup(t, func(c *Config) {
				c.Users = mappedUsers{subject: subject}
				c.EmailVerification, c.BlockUnverified = true, true
				c.AuthURL, c.URLKey = c.Issuer+"/auth", secret()
				c.Notify = func(_ context.Context, _, _, value string) error { link = value; return nil }
				c.Hooks.TokenClaimsUsing = func(_ context.Context, token TokenContext) (map[string]any, error) {
					if token.Subject != subject || token.UserID != 1 {
						t.Errorf("unexpected mint identity %v", token)
					}
					return map[string]any{"sub": "1"}, nil
				}
			})
			f.call(t, 201, "POST", "/auth/register", creds(), "", "")
			u, err := url.Parse(link)
			if err != nil || !strings.Contains(u.Path, "/verify/"+subject+"/") {
				t.Fatal("missing public subject in verification link", err)
			}
			f.call(t, 204, "GET", u.RequestURI(), nil, "", "")
			login := f.call(t, 200, "POST", "/auth/login", creds(), "", "")
			pair, err := f.RotateRefreshToken(ctx, login["refresh_token"].(string))
			if err != nil {
				t.Fatal(err)
			}
			claims, err := f.Verify(ctx, pair.AccessToken)
			if err != nil || claims == nil || claims.Subject != subject {
				t.Fatal("unexpected access subject", err)
			}
			p, err := f.ClaimSession(ctx, pair.AccessToken)
			if err != nil || p == nil || p.ID != 1 || p.AuthIdentifier() != subject {
				t.Fatal("unexpected identity", err)
			}
			if profile := f.call(t, 200, "GET", "/user", nil, pair.AccessToken, ""); profile["data"].(object)["id"] != subject {
				t.Fatal("wrong public ID")
			}
			proof := f.call(t, 200, "POST", "/auth/confirm-password", creds(), pair.AccessToken, "")["confirmation_token"].(string)
			export := f.call(t, 200, "GET", "/auth/account/export", nil, pair.AccessToken, proof)
			direct, err := f.ExportAccount(ctx, subject)
			if err != nil || direct["account"].(object)["id"] != subject || export["account"].(object)["id"] != subject {
				t.Fatal("wrong export identity", err)
			}
			if err = f.Release(ctx, subject, "confirm"); err != nil {
				t.Fatal(err)
			}
			f.call(t, 200, "POST", "/auth/password", object{"current_password": "password", "password": "new-password", "password_confirmation": "new-password"}, pair.AccessToken, "")
			f.call(t, 204, "POST", "/auth/logout", object{}, pair.AccessToken, "")
			f.call(t, 401, "GET", "/user", nil, pair.AccessToken, "")
			if _, err = f.StartSessionForSubject(ctx, subject, SessionOptions{}); err != nil {
				t.Fatal(err)
			}
			for _, alias := range []string{"1", strings.ToLower(subject), strings.ToUpper(subject)} {
				if alias == subject {
					continue
				}
				if _, err = f.StartSessionForSubject(ctx, alias, SessionOptions{}); !errors.Is(err, sql.ErrNoRows) {
					t.Fatal("accepted alias", alias, err)
				}
				if data, err := f.ExportAccount(ctx, alias); data != nil || !errors.Is(err, sql.ErrNoRows) {
					t.Fatal("exported alias", alias, err)
				}
			}
		})
	}
}

type switchingUsers struct{ DatabaseUsers }

func (u switchingUsers) FindByIdentifier(ctx context.Context, field, value string) (models.User, error) {
	if db.InTransaction(ctx) {
		return u.FindByID(ctx, 2)
	}
	return u.DatabaseUsers.FindByIdentifier(ctx, field, value)
}

func TestLoginRechecksUserAndHash(t *testing.T) {
	f := setup(t, func(c *Config) { c.Users = switchingUsers{} })
	f.register(t)
	second := creds()
	second["email"] = "second@example.com"
	f.call(t, 200, "POST", "/auth/register", second, "", "")
	if _, err := f.db.Exec(t.Context(), "UPDATE lukk_users SET password=(SELECT password FROM lukk_users WHERE id=1) WHERE id=2"); err != nil {
		t.Fatal(err)
	}
	f.call(t, 422, "POST", "/auth/login", creds(), "", "")
}

func TestInvalidSubjectMapping(t *testing.T) {
	f := setup(t, nil)
	access, _ := f.register(t)
	for _, alias := range []string{"", "0", "-1", "01", "+1", "1.0", "9223372036854775808"} {
		if _, err := f.StartSessionForSubject(t.Context(), alias, SessionOptions{}); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("accepted alias %q", alias)
		}
	}
	for _, invalid := range []string{".", "..", "-0", "-05", "-abc", "a/b", "a?b", "a#b", "a%2fb", "a\x00b", strings.Repeat("a", 256)} {
		f.cfg.Users = mappedUsers{subject: invalid}
		if _, err := f.StartSession(t.Context(), 1, nil); err == nil {
			t.Errorf("minted unsafe subject %q", invalid)
		}
	}
	if c, err := f.Verify(t.Context(), access); err != nil || c != nil {
		t.Fatal("verified an unmapped subject", err)
	}
}

func TestSessionActions(t *testing.T) {
	ctx := t.Context()
	repo := &failingTokens{}
	var events []Event
	f := setup(t, func(c *Config) {
		c.RefreshTokens = repo
		c.ClaimSeconds = 10
		c.Hooks.OnEvent = func(_ context.Context, e Event) { events = append(events, e) }
	})
	access, raw := f.register(t)
	repo.fail = true
	if p, err := f.RotateRefreshToken(ctx, raw); err == nil || errors.Is(err, ErrInvalidRefreshToken) || p != (TokenPair{}) {
		t.Fatal("missing rotation failure", err)
	}
	repo.fail = false
	next, err := f.RotateRefreshToken(ctx, raw)
	if err != nil || next.RefreshToken == "" || next.RefreshToken == raw {
		t.Fatal("rotation rolled back incorrectly", err)
	}
	f.nowAt = f.nowAt.Add(31 * time.Second)
	if _, err := f.RotateRefreshToken(ctx, raw); !errors.Is(err, ErrInvalidRefreshToken) {
		t.Fatal("replay", err)
	}
	if len(events) != 1 || events[0].Kind != RefreshTokenReused {
		t.Fatal("expected a single replay event", events)
	}
	for _, token := range []string{access, next.AccessToken} {
		if p, err := f.ClaimSession(ctx, token); err != nil || p != nil {
			t.Fatal("replay did not revoke session", err)
		}
	}
	unclaimed, err := f.StartSession(ctx, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := f.Verify(ctx, unclaimed.AccessToken); err != nil || c == nil {
		t.Fatal("verify", err)
	}
	f.nowAt = f.nowAt.Add(906 * time.Second)
	if p, err := f.ClaimSession(ctx, unclaimed.AccessToken); err != nil || p != nil {
		t.Fatal("late claim accepted", err)
	}
	if _, err := f.RotateRefreshToken(ctx, unclaimed.RefreshToken); !errors.Is(err, ErrInvalidRefreshToken) {
		t.Fatal("late claim did not revoke", err)
	}
	if len(events) != 2 || events[1].Kind != SessionUnclaimed {
		t.Fatal("missing unclaimed session event", events)
	}
}

func TestStoredSubjects(t *testing.T) {
	f := setup(t, nil)
	checkStoredSubjects(t, f)
}

func checkStoredSubjects(t *testing.T, f *fixture) {
	t.Helper()
	ctx := f.db.Context(t.Context())
	subject := "01J7ZY8JT8BZ5GRT0G6XC598F2"
	users := SubjectUsers{Generate: func() string { return subject }}
	config := f.cfg
	config.Users = users
	s, err := NewWithDatabase(f.db, config)
	if err != nil {
		t.Fatal(err)
	}
	client := serveFixture(t, s)
	first := creds()
	first["email"] = "first-subject@example.com"
	access := client.call(t, 200, "POST", "/auth/register", first, "", "")["access_token"].(string)
	p, err := s.ClaimSession(ctx, access)
	if err != nil || p == nil || p.AuthIdentifier() != subject {
		t.Fatal("missing stored subject", err)
	}
	if _, err = users.ResolveSubject(ctx, strings.ToLower(subject)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("noncanonical subject found", err)
	}
	if err = users.Bind(ctx, p.ID, "new-id"); err == nil {
		t.Fatal("replaced existing subject")
	}
	second := creds()
	second["email"] = "second-subject@example.com"
	client.call(t, 500, "POST", "/auth/register", second, "", "")
	if _, err = users.FindByIdentifier(ctx, "email", second["email"].(string)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("subject conflict left a user", err)
	}
	restarted, err := NewWithDatabase(f.db, config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = restarted.StartSessionForSubject(ctx, subject, SessionOptions{}); err != nil {
		t.Fatal("mapping lost on restart", err)
	}
	proof := client.call(t, 200, "POST", "/auth/confirm-password", first, access, "")["confirmation_token"].(string)
	client.call(t, 204, "DELETE", "/auth/account", nil, access, proof)
	if _, err = users.ResolveSubject(ctx, subject); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("orphaned subject", err)
	}
}

type inconsistentSubjects struct {
	DatabaseUsers
	reverse   int64
	lookupErr error
}

func (p inconsistentSubjects) ResolveSubject(context.Context, string) (int64, error) {
	return p.reverse, p.lookupErr
}

func TestSubjectProviderBoundaries(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	users := DatabaseUsers{}
	if _, err := users.FindByIdentifier(ctx, "password", "secret"); err == nil {
		t.Fatal("password allowed as identifier")
	}
	if _, err := users.Subject(ctx, 0); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("invalid primary key", err)
	}
	links := SubjectUsers{}
	if err := links.RegisterSubject(ctx, 1); err == nil {
		t.Fatal("registered without generator")
	}
	if err := links.Bind(ctx, 1, "not/a/segment"); err == nil {
		t.Fatal("bound unsafe subject")
	}
	f := setup(t, nil)
	f.register(t)
	f.cfg.Users = inconsistentSubjects{reverse: 0}
	if _, err := f.StartSessionForSubject(ctx, "1", SessionOptions{}); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("accepted invalid reverse lookup", err)
	}
	unavailable := errors.New("directory unreachable")
	f.cfg.Users = inconsistentSubjects{lookupErr: unavailable}
	if _, err := f.StartSession(ctx, 1, nil); !errors.Is(err, unavailable) {
		t.Fatal("lost reverse lookup error", err)
	}
	f.cfg.Users = inconsistentSubjects{reverse: 2}
	if pair, err := f.StartSession(ctx, 1, nil); err == nil || pair != (TokenPair{}) {
		t.Fatal("minted a session with inconsistent mapping")
	}
	f.cfg.Users = memberUsers()
	const public = "01J7ZY8JT8BZ5GRT0G6XC598F2"
	p := Principal{server: f.Server, Subject: public, ID: 17}
	if p.Resource().ID != public {
		t.Fatal("returned local primary key instead of public host identity")
	}
}

type zeroAccountProvider struct{ DatabaseUsers }

func (zeroAccountProvider) Subject(context.Context, int64) (string, error)        { return "alice", nil }
func (zeroAccountProvider) ResolveSubject(context.Context, string) (int64, error) { return 0, nil }

func TestMappedAccountRequiresPositiveLocalKey(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := &Server{cfg: Config{Users: zeroAccountProvider{}}}
	if _, err := s.resolveSubject(ctx, "alice"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	if _, err := s.subjectFor(ctx, 0); err == nil {
		t.Fatal("zero ID resolved")
	}
	if err := (SubjectUsers{}).Bind(ctx, 0, "alice"); err == nil || err.Error() != "invalid public subject mapping" {
		t.Fatal(err)
	}
}
