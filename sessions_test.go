//go:build integration

package lukk

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/db"
)

func TestStartSessionStorageFailures(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, query string }{
		{"begin", "begin"},
		{"owner", "from lukk_users"},
		{"family", "insert into lukk_families"},
		{"pinned grant readback", "from lukk_families where id"},
		{"issuance", "insert into lukk_issuance"},
		{"commit", "commit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSessionStoreFixture(t, nil)
			f.register(t)
			f.query = tc.query
			if pair, err := f.StartSession(t.Context(), 1, []string{"orders.read"}); !errors.Is(err, errSessionStore) || pair != (TokenPair{}) {
				t.Fatal("failed mint released a pair or masked the error", err)
			}
			if families, err := f.SessionsForSubject(t.Context(), "1"); err != nil || len(families) != 1 {
				t.Fatal("incomplete session committed", err)
			}
		})
	}
}

type reassignedSubjects struct {
	DatabaseUsers
	first         bool
	inTransaction bool
}

func (p *reassignedSubjects) Subject(ctx context.Context, id int64) (string, error) {
	if p.first || p.inTransaction && !db.InTransaction(ctx) {
		p.first = false
		return "original", nil
	}
	return "replacement", nil
}

func (*reassignedSubjects) ResolveSubject(context.Context, string) (int64, error) { return 1, nil }

func TestStartSessionRequiresStableIdentity(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	f.register(t)
	for _, tc := range []struct {
		name   string
		locked bool
	}{
		{"before mint", false}, {"after row lock", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.cfg.Users = &reassignedSubjects{first: true, inTransaction: tc.locked}
			pair, err := f.StartSessionForSubject(t.Context(), "original", SessionOptions{})
			if pair != (TokenPair{}) || err == nil || !tc.locked && !errors.Is(err, sql.ErrNoRows) {
				t.Fatal("accepted a reassigned subject", err)
			}
		})
	}
	f.cfg.Users = DatabaseUsers{}
	if families, err := f.SessionsForSubject(t.Context(), "1"); err != nil || len(families) != 1 {
		t.Fatal("mint left an orphaned session", err)
	}
}

func TestSessionInputFailures(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	f.register(t)
	method := strings.Repeat("x", 64)
	if pair, err := f.StartSessionWith(t.Context(), 1, SessionOptions{Methods: []string{method, method, method, method}}); err == nil || pair != (TokenPair{}) {
		t.Fatal("accepted oversized authentication method list")
	}
	if pair, err := f.StartSession(t.Context(), 1, []string{"read write"}); err == nil || pair != (TokenPair{}) {
		t.Fatal("accepted multiple grants as one")
	}
	f.cfg.Hooks.TokenClaimsUsing = func(context.Context, TokenContext) (map[string]any, error) { return nil, errSessionStore }
	if result, err := f.Attempt(t.Context(), "client", "user@example.com", "password"); !errors.Is(err, errSessionStore) || result.Pair != nil {
		t.Fatal("failed claims resolver issued a session", err)
	}
	if families, err := f.SessionsForSubject(t.Context(), "1"); err != nil || len(families) != 1 {
		t.Fatal("failed session was committed", err)
	}
}

func TestRefreshPruningBeforeInstallation(t *testing.T) {
	t.Parallel()
	d, err := Connect("sqlite::memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := (DatabaseRefreshTokens{}).PruneExpired(d.Context(t.Context()), 1); err != nil {
		t.Fatal("uninstalled refresh store must be skipped by pruning", err)
	}
}

func TestRefreshTokenHistory(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f, fault := faultFixture(t, nil)
	_, raw := f.register(t)
	if _, err := f.RotateRefreshToken(ctx, raw); err != nil {
		t.Fatal(err)
	}
	cfg := f.cfg
	cfg.Guard, cfg.Audience = "staff", "staff"
	other, err := NewWithDatabase(f.db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = other.StartSession(ctx, 1, nil); err != nil {
		t.Fatal(err)
	}
	if err = f.RevokeSessionsForSubject(ctx, "1", ""); err != nil {
		t.Fatal(err)
	}
	fault.retry(t, "refresh token history", func() error {
		rows, err := f.RefreshTokensForSubject(ctx, "1")
		if err != nil {
			if rows != nil {
				t.Fatal("returned uncommitted history")
			}
			return err
		}
		if len(rows) != 2 || rows[0].ID != rows[1].ID || rows[0].Rotated == nil || rows[1].Rotated != nil {
			t.Fatal("expected a parent and its successor")
		}
		for _, row := range rows {
			if row.Revoked == nil || row.GuardName != f.GuardName() || row.UserID != 1 || row.AMR != "pwd" {
				t.Fatal("incomplete or foreign history")
			}
		}
		return nil
	})
	if rows, err := other.RefreshTokensForSubject(ctx, "1"); err != nil || len(rows) != 1 || rows[0].Revoked != nil {
		t.Fatal("staff history affected by another guard", err)
	}
	f.cfg.RefreshTokens = familyOnlyStore{DatabaseRefreshTokens{}}
	if rows, err := f.RefreshTokensForSubject(ctx, "1"); err == nil || rows != nil {
		t.Fatal("reported families as individual tokens")
	}
	f.cfg.RefreshTokens = foreignHistory{}
	if rows, err := f.RefreshTokensForSubject(ctx, "1"); err == nil || rows != nil {
		t.Fatal("returned history for another guard")
	}
}

func TestStoredMethodsOnRotation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t, nil)
	_, raw := f.register(t)
	for _, bad := range []string{"pwd\u00a0mfa", "pwd  mfa", "mfa " + strings.Repeat("x", 65), strings.Repeat("webauthn ", 40)} {
		if _, err := f.db.Exec(ctx, "UPDATE lukk_families SET amr=? WHERE user_id=1", bad); err != nil {
			t.Fatal(err)
		}
		pair, err := f.RotateRefreshToken(ctx, raw)
		if err != nil {
			t.Fatal(err)
		}
		raw = pair.RefreshToken
		claims := f.verify(pair.AccessToken)
		if claims == nil || claims.AMR != nil || claims.AuthTime != f.nowAt.Unix() {
			t.Fatal("malformed methods propagated or authentication time lost")
		}
		data, err := f.ExportAccount(ctx, "1")
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range data["sessions"].([]object) {
			if row["amr"] != nil || row["authenticated_at"] == nil {
				t.Fatal("export misrepresented the sign-in")
			}
		}
	}
}

type jsonAuthenticationStore struct {
	DatabaseRefreshTokens
	record string
}

func (s jsonAuthenticationStore) FindFamilyForUpdate(ctx context.Context, guard, id string) (models.Family, error) {
	f, err := s.DatabaseRefreshTokens.FindFamilyForUpdate(ctx, guard, id)
	f.AuthenticationJSON = &s.record
	return f, err
}
func (s jsonAuthenticationStore) HistoryForUser(ctx context.Context, guard string, id int64) ([]models.SessionRecord, error) {
	rows, err := s.DatabaseRefreshTokens.HistoryForUser(ctx, guard, id)
	for i := range rows {
		rows[i].AuthenticationJSON = &s.record
	}
	return rows, err
}

func TestRepositorySessionAuthentication(t *testing.T) {
	t.Parallel()
	for _, withClaims := range []bool{false, true} {
		f := setup(t, func(c *Config) {
			c.TwoFactor = true
			if withClaims {
				c.Hooks.TokenClaimsUsing = func(context.Context, TokenContext) (map[string]any, error) {
					return object{"tenant": "example", "auth_time": 123, "amr": []string{"mfa"}}, nil
				}
			}
		})
		ctx := t.Context()
		_, raw := f.register(t)
		at := f.nowAt.Unix()
		if _, err := f.db.Exec(ctx, "UPDATE lukk_users SET confirmed=?,totp=? WHERE id=1", at, []byte("sealed")); err != nil {
			t.Fatal(err)
		}
		mfa := []string{"pwd", "otp", "mfa"}
		for _, tc := range []struct {
			stored   string
			methods  []string
			authTime int64
			recent   bool
		}{
			{`["pwd","otp","mfa"]`, mfa, -1, false},
			{`{"amr":["pwd","otp","mfa"],"auth_time":"7"}`, mfa, -1, false},
			{"", nil, -1, false},
			{SessionAuthentication{Methods: []string{"pwd mfa"}, AuthTime: &at}.Encode(), []string{"pwd mfa"}, at, false},
			{SessionAuthentication{Methods: mfa, AuthTime: &at}.Encode(), mfa, at, true},
		} {
			f.cfg.RefreshTokens = jsonAuthenticationStore{record: tc.stored}
			pair, err := f.RotateRefreshToken(ctx, raw)
			if err != nil {
				t.Fatal(err)
			}
			raw = pair.RefreshToken
			claims := f.verify(pair.AccessToken)
			if claims == nil || claims.AuthTime != tc.authTime || !slices.Equal(claims.AMR, tc.methods) {
				t.Fatal("rotation changed repository sign-in evidence")
			}
			payload, err := base64.RawURLEncoding.DecodeString(strings.Split(pair.AccessToken, ".")[1])
			if err != nil || bytes.Contains(payload, []byte(`"auth_time"`)) != (tc.authTime >= 0) {
				t.Fatal("unknown auth_time must be omitted", err)
			}
			proof, err := f.ConfirmPassword(ctx, "client", pair.AccessToken, "password")
			if tc.recent {
				if err != nil || proof == "" {
					t.Fatal("valid MFA not recognized", err)
				}
			} else {
				requireRefusal(t, err, 422, "password")
			}
			data, err := f.ExportAccount(ctx, "1")
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range data["sessions"].([]object) {
				methods, _ := r["amr"].([]string)
				if !slices.Equal(methods, tc.methods) || (r["authenticated_at"] != nil) != (tc.authTime >= 0) {
					t.Fatal("export inferred a missing time or lost methods")
				}
			}
		}
	}
}
