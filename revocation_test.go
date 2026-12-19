//go:build integration

package lukk

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stsepelin/lukk-go/models"
)

type misroutedFamilyStore struct{ DatabaseRefreshTokens }

func (misroutedFamilyStore) AllForUser(_ context.Context, guard string, id int64) ([]models.Family, error) {
	return []models.Family{{ID: "other", GuardName: guard, UserID: id + 1}}, nil
}

func newSessionDenylist() *sharedRevocations {
	return &sharedRevocations{tokens: map[string]time.Time{}, families: map[string]time.Time{}}
}

func TestRevocationRejectsMisroutedFamilies(t *testing.T) {
	t.Parallel()
	d := newSessionDenylist()
	f := setup(t, func(c *Config) { c.Denylist = d })
	raw, _ := f.register(t)
	f.cfg.RefreshTokens = misroutedFamilyStore{}
	if families, err := f.SessionsForSubject(t.Context(), "1"); err == nil || families != nil {
		t.Fatal("exposed another user's history")
	}
	if err := f.RevokeSessions(t.Context(), 1, ""); err == nil || len(d.families) != 0 {
		t.Fatal("revoked another user's family")
	}
	f.cfg.RefreshTokens = DatabaseRefreshTokens{}
	f.cfg.DisableLogoutAll = true
	if err := f.RevokeAllSessions(t.Context(), raw); err == nil {
		t.Fatal("logout-all bypassed guard policy")
	}
	f.call(t, 200, "GET", "/user", nil, raw, "")
}

func TestRevocationStorageFailures(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, query string }{
		{"resolve bearer", "from lukk_issuance"},
		{"list", "from lukk_families where user_id"},
		{"single lifetime", "max(lifetime)"},
		{"bulk lifetime", "max(lifetime)"},
		{"publish", ""},
		{"revoke selected", "update lukk_families set revoked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			d := newSessionDenylist()
			f := newSessionStoreFixture(t, func(c *Config) { c.Denylist = d })
			access, token := f.register(t)
			f.query = tc.query
			var err error
			switch tc.name {
			case "resolve bearer":
				err = f.RevokeAllSessions(ctx, access)
			case "single lifetime":
				err = f.EndSession(ctx, "", []string{token}, "client")
			default:
				if tc.name == "publish" {
					d.writeErr = errSessionStore
				}
				err = f.RevokeSessions(ctx, 1, "")
			}
			published := 0
			if tc.name == "revoke selected" {
				published = 1
			}
			if !errors.Is(err, errSessionStore) || len(d.families) != published {
				t.Fatal("revocation proceeded despite failure", err)
			}
			f.assertUnspent(t, token)
		})
	}
}

type mintDuringRevocation struct {
	*sharedRevocations
	late models.Family
}

func (d mintDuringRevocation) RevokeFamily(ctx context.Context, id string, until time.Time) error {
	if err := d.sharedRevocations.RevokeFamily(ctx, id, until); err != nil {
		return err
	}
	return (DatabaseRefreshTokens{}).CreateFamily(ctx, d.late)
}

func TestRevokeOnlyPublishedFamilies(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	access, _ := f.register(t)
	keep := f.verify(access).Family
	p, err := f.StartSession(t.Context(), 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	target := f.verify(p.AccessToken).Family
	d := mintDuringRevocation{newSessionDenylist(), models.Family{ID: secret(), GuardName: f.GuardName(), UserID: 1, Created: f.nowAt.Unix(), Expires: f.nowAt.Unix() + 600}}
	f.cfg.Denylist = d
	if err = f.RevokeSessions(t.Context(), 1, keep); err != nil {
		t.Fatal(err)
	}
	families, err := f.SessionsForSubject(t.Context(), "1")
	if err != nil || len(families) != 3 || len(d.families) != 1 {
		t.Fatal("unexpected session set", err)
	}
	for _, family := range families {
		_, published := d.families[family.ID]
		if published != (family.ID == target) || published != (family.Revoked != nil) {
			t.Fatal("published revocation and storage diverged")
		}
	}
}
