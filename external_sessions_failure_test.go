//go:build integration

package lukk

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A valid bearer can expire or become revoked between the initial
// verification and acquisition of the writer transaction.
type changingSessionDenylist struct {
	*sharedRevocations
	afterRead func()
}

func (d *changingSessionDenylist) Revoked(ctx context.Context, token, family string) (bool, error) {
	denied, err := d.sharedRevocations.Revoked(ctx, token, family)
	if d.afterRead != nil {
		d.afterRead()
		d.afterRead = nil
	}
	return denied, err
}

func TestExternalBearerRechecked(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"expiry before claim", "expiry before logout", "revoked before claim", "token revoked before logout"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			f := setup(t, func(c *Config) { c.Limits = map[string]RateLimit{"refresh": {Attempts: 1}} })
			f.register(t)
			token := coIssued(t, f.Server, "1", "jti", "session")
			d := &changingSessionDenylist{sharedRevocations: newSessionDenylist()}
			f.cfg.Denylist = d
			switch mode {
			case "revoked before claim":
				d.afterRead = func() { d.families["session"] = f.nowAt.Add(time.Minute) }
			case "token revoked before logout":
				if err := f.RevokeAccess(ctx, token); err != nil {
					t.Fatal(err)
				}
				// Keep the database revocation, then simulate a cache miss.
				delete(d.tokens, "jti")
			default:
				d.afterRead = func() { f.nowAt = f.nowAt.Add(20 * time.Minute) }
			}
			switch mode {
			case "expiry before claim", "revoked before claim":
				if p, err := f.ClaimSession(ctx, token); err != nil || p != nil {
					t.Fatal("accepted stale external bearer", err)
				}
			default:
				if err := f.EndSession(ctx, token, []string{"unknown"}, "client"); err != nil {
					t.Fatal(err)
				}
				var limited *LogoutRateLimitError
				if err := f.EndSession(ctx, "", []string{"unknown"}, "client"); !errors.As(err, &limited) || len(d.families) != 0 {
					t.Fatal("stale bearer granted free logout", err)
				}
			}
		})
	}
}

func TestExternalDenialFailures(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, query string }{
		{"token write", "insert into lukk_denials"},
		{"family deadline", "max(lifetime)"},
		{"logout deadline", "max(lifetime)"},
		{"logout reservation", "max(expires)"},
		{"all sessions", "insert into lukk_denials"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newSessionDenylist()
			f := newSessionStoreFixture(t, func(c *Config) { c.Denylist = d })
			f.register(t)
			ctx := t.Context()
			token := coIssued(t, f.Server, "1", "jti", "session")
			f.query = tc.query
			var err error
			switch tc.name {
			case "token write":
				err = f.RevokeAccess(ctx, token)
			case "family deadline":
				err = f.RevokeSession(ctx, "session")
			case "logout deadline", "logout reservation":
				err = f.EndSession(ctx, token, nil, "client")
			case "all sessions":
				err = f.RevokeAllSessions(ctx, token)
			}
			if !errors.Is(err, errSessionStore) || len(d.tokens) != 0 || len(d.families) != 0 {
				t.Fatal("partial denial published", err)
			}
			if p, err := f.ClaimSession(ctx, token); err != nil || p == nil {
				t.Fatal("partial denial committed", err)
			}
		})
	}
}

func TestVerifierClassificationIsLocal(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t, nil)
	f.register(t)
	raw := coIssued(t, f.Server, "1", "test", "external")
	source, err := f.Verify(ctx, raw)
	if err != nil || source == nil || !source.external {
		t.Fatal("expected co-issued claims", err)
	}
	c := f.cfg
	c.LocalSessionsOnly = true
	c.TokenVerifier = verifyFunc(func(context.Context, string) (*AccessClaims, error) { return source, nil })
	local, err := NewWithDatabase(f.db, c)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := local.ClaimSession(ctx, raw); p != nil || err != nil || !source.external {
		t.Fatal("custom verifier supplied a session classification or its result was modified", err)
	}
}
