//go:build integration

package lukk

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestEndSessionStorageFailures(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, query string }{
		{"snapshot", "from lukk_tokens t join"},
		{"family", "from lukk_families where id"},
		{"parent", "from lukk_tokens where digest"},
		{"revoke", "update lukk_families set revoked"},
		{"spend", "update lukk_families set revoked"},
		{"charge", "update lukk_limits set expires"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSessionStoreFixture(t, nil)
			access, token := f.register(t)
			bearer := ""
			if tc.name == "spend" {
				bearer = access
			}
			f.query = tc.query
			err := f.EndSession(t.Context(), bearer, []string{token, "miss"}, "client")
			if !errors.Is(err, errSessionStore) {
				t.Fatal("logout failed to report storage error", err)
			}
			f.assertUnspent(t, token)
		})
	}
}

type unavailableSessionOwner struct{ DatabaseUsers }

func (unavailableSessionOwner) ResolveSubject(context.Context, string) (int64, error) {
	return 0, errSessionStore
}

func TestEndSessionSubjectAndMissBudget(t *testing.T) {
	t.Parallel()
	f := newSessionStoreFixture(t, func(c *Config) { c.Limits = map[string]RateLimit{"refresh": {Attempts: 1, DecaySeconds: 90}} })
	access, token := f.register(t)
	f.cfg.Users = unavailableSessionOwner{}
	if err := f.EndSession(t.Context(), access, []string{token}, "client"); !errors.Is(err, errSessionStore) {
		t.Fatal("ignored owner failure", err)
	}
	f.assertUnspent(t, token)
	f.cfg.Users = DatabaseUsers{}
	if err := f.EndSession(t.Context(), "", []string{"miss"}, "client"); err != nil {
		t.Fatal(err)
	}
	var limited *LogoutRateLimitError
	err := f.EndSession(t.Context(), "", []string{token}, "client")
	if !errors.As(err, &limited) || limited.RetryAfter != 90*time.Second || limited.Error() != "too many logout attempts" {
		t.Fatal("wrong logout throttle", err)
	}
	f.assertUnspent(t, token)
}
