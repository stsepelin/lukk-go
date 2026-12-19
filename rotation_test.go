//go:build integration

package lukk

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/db"
)

var errSessionStore = errors.New("session store unavailable")

// Exercise the real repositories and abort exactly one storage operation,
// so both the error and the state committed afterwards can be checked.
type sessionStoreFixture struct {
	*fixture
	query string
	skip  int
}

func newSessionStoreFixture(t *testing.T, configure func(*Config)) *sessionStoreFixture {
	t.Helper()
	f := &sessionStoreFixture{}
	d := failureDatabase(t, func(query string, _ []driver.NamedValue) error {
		if f.query != "" && strings.Contains(strings.ToLower(strings.ReplaceAll(query, "\"", "")), f.query) {
			if f.skip > 0 {
				f.skip--
				return nil
			}
			f.query = ""
			return errSessionStore
		}
		return nil
	})
	cfg := testConfig()
	if configure != nil {
		configure(&cfg)
	}
	s, err := NewWithDatabase(d, cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.fixture = serveFixture(t, s)
	return f
}

func (f *sessionStoreFixture) assertUnspent(t *testing.T, token string) {
	t.Helper()
	family, parent, err := (DatabaseRefreshTokens{}).FindByHash(f.db.Context(t.Context()), f.GuardName(), f.refreshDigest(token))
	if err != nil || parent.Rotated != nil || family.Revoked != nil || family.Claimed != nil || family.Rotated != nil {
		t.Fatal("initial session changed despite failure", err)
	}
}

func TestRotateStorageFailures(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, query string }{
		{"preflight", "from lukk_tokens t join"},
		{"snapshot", "from lukk_tokens t join"},
		{"owner", "from lukk_users"},
		{"family", "from lukk_families where id"},
		{"parent", "from lukk_tokens where digest"},
		{"claim", "update lukk_families set claimed"},
		{"rotate", "update lukk_tokens set rotated"},
		{"touch", "update lukk_families set rotated"},
		{"origin", "insert into lukk_issuance"},
		{"commit", "commit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSessionStoreFixture(t, nil)
			_, token := f.register(t)
			if tc.name == "preflight" {
				f.cfg.Hooks.TokenClaimsUsing = func(context.Context, TokenContext) (map[string]any, error) {
					t.Fatal("preflight failed before claims could be issued")
					return nil, nil
				}
			}
			if tc.name == "snapshot" {
				f.skip = 1
				f.cfg.RefreshTokens = movingSession{change: "missing preflight"}
			}
			f.query = tc.query
			if pair, err := f.RotateRefreshToken(t.Context(), token); !errors.Is(err, errSessionStore) || pair != (TokenPair{}) {
				t.Fatal("failed rotation exposed a token or hid the storage error", err)
			}
			f.assertUnspent(t, token)
			f.cfg.RefreshTokens = DatabaseRefreshTokens{}
			f.cfg.Hooks.TokenClaimsUsing = nil
			if _, err := f.RotateRefreshToken(t.Context(), token); err != nil {
				t.Fatal("parent could not be retried", err)
			}
		})
	}
}

// Simulate a repository in which a row disappears or changes hands
// between an unlocked lookup and the caller's locked re-read.
type movingSession struct {
	DatabaseRefreshTokens
	change string
}

func (s movingSession) FindByHash(ctx context.Context, guard string, hash []byte) (models.Family, models.RefreshToken, error) {
	family, parent, err := s.DatabaseRefreshTokens.FindByHash(ctx, guard, hash)
	switch s.change {
	case "missing owner":
		family.UserID++
	case "missing preflight":
		if !db.InTransaction(ctx) {
			return models.Family{}, models.RefreshToken{}, sql.ErrNoRows
		}
	case "foreign preflight":
		if !db.InTransaction(ctx) {
			family.GuardName = "foreign"
		}
	case "changed pin":
		if !db.InTransaction(ctx) {
			family.Scope = new("")
		}
	}
	return family, parent, err
}

func (s movingSession) FindFamilyForUpdate(ctx context.Context, guard, id string) (models.Family, error) {
	f, err := s.DatabaseRefreshTokens.FindFamilyForUpdate(ctx, guard, id)
	switch s.change {
	case "missing family":
		return models.Family{}, sql.ErrNoRows
	case "owner changed":
		f.UserID++
	case "guard changed":
		f.GuardName = "other"
	}
	return f, err
}

func (s movingSession) FindForUpdate(ctx context.Context, hash []byte) (models.RefreshToken, error) {
	token, err := s.DatabaseRefreshTokens.FindForUpdate(ctx, hash)
	switch s.change {
	case "missing token":
		return models.RefreshToken{}, sql.ErrNoRows
	case "token moved":
		token.Family = "different"
	}
	return token, err
}

func TestRefreshOwnershipRechecked(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"missing owner", "missing family", "owner changed", "guard changed", "missing token", "token moved"} {
		t.Run(change, func(t *testing.T) {
			f := newSessionStoreFixture(t, nil)
			_, token := f.register(t)
			f.cfg.RefreshTokens = movingSession{change: change}
			if pair, err := f.RotateRefreshToken(t.Context(), token); !errors.Is(err, ErrInvalidRefreshToken) || pair != (TokenPair{}) {
				t.Fatal("rotation accepted an inconsistent record", err)
			}
			if err := f.EndSession(t.Context(), "", []string{token}, "client"); err != nil {
				t.Fatal("logout should treat stale records as a miss", err)
			}
			f.assertUnspent(t, token)
		})
	}
}

func TestRotationCannotOverwritePreviousTimestamp(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	_, token := f.register(t)
	ctx := f.db.Context(t.Context())
	if _, err := f.RotateRefreshToken(ctx, token); err != nil {
		t.Fatal(err)
	}
	if err := f.cfg.RefreshTokens.MarkRotated(ctx, f.refreshDigest(token), f.nowAt.Unix()+600); err == nil {
		t.Fatal("rotation accepted an already rotated parent")
	}
	_, parent, err := f.cfg.RefreshTokens.FindByHash(ctx, f.GuardName(), f.refreshDigest(token))
	if err != nil || parent.Rotated == nil || *parent.Rotated != f.nowAt.Unix() {
		t.Fatal("rotation changed the grace window", err)
	}
}

func TestRefreshPreflightCannotRunHooksInsideTransaction(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"missing preflight", "foreign preflight", "changed pin", "revoked", "denied"} {
		t.Run(change, func(t *testing.T) {
			ctx := t.Context()
			f := newSessionStoreFixture(t, nil)
			raw, token := f.register(t)
			fid := f.verify(raw).Family
			switch change {
			case "revoked":
				if err := f.RevokeSession(ctx, fid); err != nil {
					t.Fatal(err)
				}
			case "denied":
				d := newSessionDenylist()
				d.families[fid] = f.nowAt
				f.cfg.Denylist = d
			default:
				f.cfg.RefreshTokens = movingSession{change: change}
			}
			f.cfg.Hooks.AbilitiesUsing = func(context.Context, TokenContext) ([]string, error) {
				t.Fatal("unapproved preflight reached application code")
				return nil, nil
			}
			want := ErrRefreshReadConflict
			if change == "revoked" || change == "denied" {
				want = ErrInvalidRefreshToken
			}
			if pair, err := f.RotateRefreshToken(ctx, token); !errors.Is(err, want) || pair != (TokenPair{}) {
				t.Fatal("rejected preflight allowed a mint", err)
			}
			if change == "revoked" || change == "denied" {
				family, parent, err := (DatabaseRefreshTokens{}).FindByHash(f.db.Context(ctx), f.GuardName(), f.refreshDigest(token))
				if err != nil || family.Revoked == nil || parent.Rotated != nil {
					t.Fatal("expected a revoked family with an unspent parent", err)
				}
			} else {
				f.assertUnspent(t, token)
			}
		})
	}
}

// A revoke between the preflight and the writer transaction must win. Run
// it directly in each callback, making this interleaving deterministic.
func TestRefreshCallbacksCanRevokeBeforeRotation(t *testing.T) {
	t.Parallel()
	for _, hook := range []string{"abilities", "claims"} {
		t.Run(hook, func(t *testing.T) {
			f := setup(t, nil)
			raw, token := f.register(t)
			called := false
			revoke := func(ctx context.Context, in TokenContext) error {
				if db.InTransaction(ctx) {
					t.Fatal("application callback executed under the rotation lock")
				}
				called = true
				if hook == "abilities" {
					return f.RevokeSession(ctx, in.FamilyID)
				}
				return f.RevokeSessionsForSubject(ctx, in.Subject, "")
			}
			if hook == "abilities" {
				f.cfg.Hooks.AbilitiesUsing = func(ctx context.Context, in TokenContext) ([]string, error) { return nil, revoke(ctx, in) }
			} else {
				f.cfg.Hooks.TokenClaimsUsing = func(ctx context.Context, in TokenContext) (map[string]any, error) { return nil, revoke(ctx, in) }
			}
			if pair, err := f.RotateRefreshToken(t.Context(), token); !errors.Is(err, ErrInvalidRefreshToken) || pair != (TokenPair{}) || !called {
				t.Fatal("a pending rotation survived revocation", err)
			}
			f.call(t, 401, "GET", "/user", nil, raw, "")
		})
	}
}

func TestRefreshContinuesAfterHandledApplicationQueryFailure(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	_, token := f.register(t)
	called := false
	f.cfg.Hooks.AbilitiesUsing = func(ctx context.Context, _ TokenContext) ([]string, error) {
		if db.InTransaction(ctx) {
			t.Fatal("callback could poison the refresh transaction")
		}
		if _, err := db.SelectOne[int](ctx, "SELECT id FROM missing_permission_table"); err == nil {
			t.Fatal("expected unavailable permissions")
		}
		called = true
		return []string{}, nil
	}
	pair, err := f.RotateRefreshToken(t.Context(), token)
	if err != nil || !called || pair.RefreshToken == "" || f.verify(pair.AccessToken).Scope != "" {
		t.Fatal("failed fallback to an empty grant", err)
	}
}

// Exercise a cold rotation against the real driver. Neither a schema lookup
// nor a raw bearer or refresh secret should reach a database query or error.
func TestRefreshQueries(t *testing.T) {
	t.Parallel()
	var access, refresh string
	var fail bool
	d := failureDatabase(t, func(query string, args []driver.NamedValue) error {
		if refresh == "" {
			return nil
		}
		sql := strings.ToLower(query)
		if strings.Contains(sql, "pragma") || strings.Contains(sql, "sqlite_master") || strings.Contains(sql, "sqlite_schema") || strings.Contains(sql, "information_schema") {
			t.Error("refresh inspected the schema")
		}
		for _, secret := range []string{access, refresh} {
			if strings.Contains(query, secret) {
				t.Error("raw token in SQL")
			}
			for _, arg := range args {
				switch v := arg.Value.(type) {
				case string:
					if strings.Contains(v, secret) {
						t.Error("raw token in SQL argument")
					}
				case []byte:
					if strings.Contains(string(v), secret) {
						t.Error("raw token in binary SQL argument")
					}
				}
			}
		}
		if fail && strings.Contains(sql, "lukk_tokens") {
			return errInjectedIO
		}
		return nil
	})
	c := testConfig()
	f, err := NewWithDatabase(d, c)
	if err != nil {
		t.Fatal(err)
	}
	access, refresh = serveFixture(t, f).register(t)
	cold, err := NewWithDatabase(d, c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = cold.RotateRefreshToken(t.Context(), refresh); err != nil {
		t.Fatal(err)
	}
	fail = true
	pair, err := cold.RotateRefreshToken(t.Context(), refresh)
	if !errors.Is(err, errInjectedIO) || pair != (TokenPair{}) || strings.Contains(err.Error(), refresh) || strings.Contains(err.Error(), access) {
		t.Fatal("rotation did not return a safe storage error")
	}
}

func requireRefreshReason(t *testing.T, f *fixture, raw, reason string) {
	t.Helper()
	pair, err := f.RotateRefreshToken(t.Context(), raw)
	var refusal *InvalidRefreshTokenError
	if pair != (TokenPair{}) || !errors.Is(err, ErrInvalidRefreshToken) || !errors.As(err, &refusal) || refusal.Reason != reason || err.Error() != ErrInvalidRefreshToken.Error() {
		t.Fatalf("expected a private %q refusal, got %v", reason, err)
	}
}

func TestRefreshRefusals(t *testing.T) {
	t.Parallel()
	for _, reason := range []string{"unknown", "expired", "revoked", "reuse", "unclaimed"} {
		t.Run(reason, func(t *testing.T) {
			f := setup(t, func(c *Config) { c.ClaimSeconds = 10 })
			access, raw := f.register(t)
			ctx := t.Context()
			switch reason {
			case "unknown":
				raw = secret()
			case "expired":
				f.nowAt = f.nowAt.Add(time.Duration(f.cfg.RefreshTTL+1) * time.Second)
			case "revoked":
				if err := f.RevokeSession(ctx, f.verify(access).Family); err != nil {
					t.Fatal(err)
				}
			case "reuse":
				if _, err := f.RotateRefreshToken(ctx, raw); err != nil {
					t.Fatal(err)
				}
				f.nowAt = f.nowAt.Add(time.Duration(f.cfg.Grace+1) * time.Second)
			case "unclaimed":
				f.nowAt = f.nowAt.Add(time.Duration(f.cfg.ClaimSeconds+1) * time.Second)
			}
			requireRefreshReason(t, f, raw, reason)
			body := f.call(t, 401, "POST", "/auth/refresh", object{"refresh_token": raw}, "", "")
			if len(body) != 1 || body["message"] != "The refresh token is invalid or has expired." {
				t.Fatal("HTTP exposed the reason for a refresh refusal")
			}
		})
	}
}

func TestInFlightFamilyRevocation(t *testing.T) {
	t.Parallel()
	for _, stage := range []string{"before rotation", "during rotation", "late read failure", "failed publication", "failed local update"} {
		t.Run(stage, func(t *testing.T) {
			ctx := t.Context()
			d := &changingSessionDenylist{sharedRevocations: newSessionDenylist()}
			var events []EventKind
			f := newSessionStoreFixture(t, func(c *Config) {
				c.Denylist = d
				c.Hooks.OnEvent = func(_ context.Context, e Event) { events = append(events, e.Kind) }
			})
			access, raw := f.register(t)
			fid := f.verify(access).Family
			deny := func() { d.families[fid] = f.nowAt.Add(time.Minute) }
			switch stage {
			case "before rotation":
				deny()
			case "during rotation":
				d.afterRead = deny
			case "late read failure":
				d.afterRead = func() { d.readErr = errSessionStore }
			case "failed publication":
				deny()
				d.writeErr = errSessionStore
			case "failed local update":
				deny()
				f.query = "update lukk_families set revoked"
			}
			if stage != "before rotation" && stage != "during rotation" {
				if pair, err := f.RotateRefreshToken(ctx, raw); !errors.Is(err, errSessionStore) || pair != (TokenPair{}) {
					t.Fatal("failed storage released a pair", err)
				}
				f.assertUnspent(t, raw)
				d.writeErr, d.readErr = nil, nil
				deny()
			}
			requireRefreshReason(t, f.fixture, raw, "revoked")
			if len(events) != 0 {
				t.Fatal("ordinary revocation emitted an alert", events)
			}
			delete(d.families, fid)
			// A repeated presentation must not touch the shared store again.
			d.readErr, d.writeErr = errSessionStore, errSessionStore
			requireRefreshReason(t, f.fixture, raw, "revoked")
			d.readErr, d.writeErr = nil, nil
			if principal, err := f.ClaimSession(ctx, access); err != nil || principal != nil {
				t.Fatal("marker expiry revived a bearer", err)
			}
			rows, err := f.RefreshTokensForSubject(ctx, "1")
			if err != nil || len(rows) == 0 {
				t.Fatal("missing history", err)
			}
			for _, r := range rows {
				if r.Revoked == nil {
					t.Fatal("marker expiry revived a refresh token")
				}
			}
		})
	}
}

type delayedRefresh struct {
	DatabaseRefreshTokens
	advance func()
}

func (d delayedRefresh) FindForUpdate(ctx context.Context, hash []byte) (models.RefreshToken, error) {
	parent, err := d.DatabaseRefreshTokens.FindForUpdate(ctx, hash)
	d.advance()
	return parent, err
}

func TestRefreshDeadlinesAfterLockWait(t *testing.T) {
	t.Parallel()
	for _, reason := range []string{"expired", "unclaimed", "reuse"} {
		t.Run(reason, func(t *testing.T) {
			f := setup(t, func(c *Config) { c.ClaimSeconds = 10 })
			_, raw := f.register(t)
			delay := f.cfg.RefreshTTL
			switch reason {
			case "unclaimed":
				delay = f.cfg.ClaimSeconds
			case "reuse":
				if _, err := f.RotateRefreshToken(t.Context(), raw); err != nil {
					t.Fatal(err)
				}
				delay = f.cfg.Grace
			}
			f.cfg.RefreshTokens = delayedRefresh{advance: func() { f.nowAt = f.nowAt.Add(time.Duration(delay+1) * time.Second) }}
			requireRefreshReason(t, f, raw, reason)
		})
	}
}

func TestRefreshConflictWithoutHooks(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"missing preflight", "changed pin"} {
		t.Run(change, func(t *testing.T) {
			f := newSessionStoreFixture(t, nil)
			f.register(t)
			pair, err := f.StartSession(t.Context(), 1, []string{"read"})
			if err != nil {
				t.Fatal(err)
			}
			f.cfg.RefreshTokens = movingSession{change: change}
			if _, err = f.RotateRefreshToken(t.Context(), pair.RefreshToken); !errors.Is(err, ErrRefreshReadConflict) {
				t.Fatal(err)
			}
			f.assertUnspent(t, pair.RefreshToken)
			f.cfg.RefreshTokens = DatabaseRefreshTokens{}
			next, err := f.RotateRefreshToken(t.Context(), pair.RefreshToken)
			if err != nil || f.verify(next.AccessToken).Scope != "read" {
				t.Fatal("grant changed after retry", err)
			}
		})
	}
}

func TestRefreshForkAlertSurvivesListenerFailure(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { c.ForkThreshold = 1 })
	access, raw := f.register(t)
	id := f.verify(access).Family
	alerts := 0
	f.cfg.Hooks.OnEvent = func(_ context.Context, e Event) {
		if e.Kind == RefreshFamilyForked {
			alerts++
			if e.LiveTokens != 3 || e.FamilyID != id {
				t.Errorf("unexpected fork event %+v", e)
			}
			panic("listener failed")
		}
	}
	ctx := f.db.Context(t.Context())
	for i := 1; i <= 3; i++ {
		p, err := f.RotateRefreshToken(ctx, raw)
		if err != nil || p.RefreshToken == "" {
			t.Fatal("lost committed successor", err)
		}
		if n, err := f.cfg.RefreshTokens.CountLive(ctx, id); err != nil || n != i {
			t.Fatalf("live=%d, want %d, err=%v", n, i, err)
		}
	}
	if alerts != 1 {
		t.Fatalf("got %d alerts", alerts)
	}
	now := f.nowAt
	f.nowAt = now.Add(time.Duration(f.cfg.RefreshTTL+1) * time.Second)
	if n, err := f.cfg.RefreshTokens.CountLive(ctx, id); err != nil || n != 0 {
		t.Fatal("expired family", n, err)
	}
	f.nowAt = now
	if err := f.RevokeSession(ctx, id); err != nil {
		t.Fatal(err)
	}
	if n, err := (DatabaseRefreshTokens{}).CountLive(ctx, id); err != nil || n != 0 {
		t.Fatal("revoked family", n, err)
	}
}

type delayedFamilyRead struct {
	DatabaseRefreshTokens
	advance func()
}

func (d delayedFamilyRead) FindFamilyForUpdate(ctx context.Context, guard, id string) (models.Family, error) {
	f, err := d.DatabaseRefreshTokens.FindFamilyForUpdate(ctx, guard, id)
	d.advance()
	return f, err
}

type delayedAccountRead struct {
	DatabaseUsers
	advance func()
}

func (d delayedAccountRead) FindByID(ctx context.Context, id int64) (models.User, error) {
	u, err := d.DatabaseUsers.FindByID(ctx, id)
	d.advance()
	return u, err
}

func TestSessionRecheckedUnderLock(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"access", "family", "claim", "external", "revoked", "store failure"} {
		t.Run(mode, func(t *testing.T) {
			f := setup(t, func(c *Config) { c.ClaimSeconds = 60 })
			access, _ := f.register(t)
			c := f.verify(access)
			ctx := t.Context()
			denies := newSessionDenylist()
			f.cfg.Denylist = denies
			waited := false
			wait := func() {
				waited = true
				switch mode {
				case "revoked":
					denies.families[c.Family] = f.nowAt.Add(time.Hour)
				case "store failure":
					denies.readErr = errInjectedIO
				case "family", "claim":
					f.nowAt = f.nowAt.Add(2 * time.Second)
				default:
					f.nowAt = f.nowAt.Add(time.Hour)
				}
			}
			if mode == "external" {
				access = coIssued(t, f.Server, "1", "co-issued", "external")
				f.cfg.Users = delayedAccountRead{advance: wait}
			} else {
				f.cfg.RefreshTokens = delayedFamilyRead{advance: wait}
			}
			if mode == "claim" {
				// The first-use window is at least the original bearer TTL.
				// Model an older family with a still-valid access token.
				if _, err := f.db.ExecContext(ctx, "UPDATE lukk_families SET created=? WHERE id=?", f.nowAt.Unix()-f.cfg.ClaimSeconds, c.Family); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "family" {
				if _, err := f.db.ExecContext(ctx, "UPDATE lukk_families SET expires=? WHERE id=?", f.nowAt.Unix()+1, c.Family); err != nil {
					t.Fatal(err)
				}
			}
			p, err := f.ClaimSession(ctx, access)
			if !waited || p != nil || (mode == "store failure" && !errors.Is(err, errInjectedIO)) || (mode != "store failure" && err != nil) {
				t.Fatal("stale claim or wrong storage outcome", waited, err)
			}
			if mode == "claim" {
				row, err := f.SessionsForSubject(ctx, "1")
				if err != nil || len(row) != 1 || row[0].Revoked == nil {
					t.Fatal("unclaimed family not revoked", err)
				}
			}
		})
	}
}

func TestExpiredDenialReservation(t *testing.T) {
	t.Parallel()
	f := newSessionStoreFixture(t, nil)
	ctx := f.db.Context(t.Context())
	key := f.bucket("session")
	if ok, err := reserveDenial(ctx, key, 10, 11); !ok || err != nil {
		t.Fatal(ok, err)
	}
	f.query = "update lukk_denials"
	if ok, err := reserveDenial(ctx, key, 11, 12); ok || !errors.Is(err, errSessionStore) {
		t.Fatal("renewal failure", ok, err)
	}
	if ok, err := reserveDenial(ctx, key, 11, 12); !ok || err != nil {
		t.Fatal("renew at expiry", ok, err)
	}
	if ok, err := reserveDenial(ctx, key, 11, 13); ok || err != nil {
		t.Fatal("duplicate reservation", ok, err)
	}
}

func TestRotationRequiresPreparedApplicationClaims(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	_, refresh := f.register(t)
	f.cfg.Hooks.TokenClaimsUsing = func(context.Context, TokenContext) (object, error) { return object{"role": "reader"}, nil }
	ctx := t.Context()
	q := request{Server: f.Server, now: f.now().Unix()}
	hash := q.refreshDigest(refresh)
	if err := q.prepareRefresh(ctx, hash); err != nil || q.mint == nil {
		t.Fatal("missing preflight", err)
	}
	q.mint = nil
	err := q.withTransaction(ctx, func() error { _, _, err := q.rotate(hash); return err })
	if !errors.Is(err, ErrRefreshReadConflict) {
		t.Fatal("rotation without application claims", err)
	}
	if _, err := f.RotateRefreshToken(ctx, refresh); err != nil {
		t.Fatal("conflict consumed token", err)
	}
}
