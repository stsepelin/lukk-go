//go:build integration

package lukk

import (
	"testing"
	"time"

	"go.laravel.com/str"
)

func TestLocalOriginSurvivesRemoval(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"prune", "dispose", "missing"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			f := setup(t, func(c *Config) { c.RefreshTTL = 60; c.AccessTTL = 900 })
			raw, _ := f.register(t)
			c := f.verify(raw)
			switch name {
			case "prune":
				f.nowAt = f.nowAt.Add(61 * time.Second)
				if _, err := f.PruneWithReport(ctx, 1); err != nil {
					t.Fatal(err)
				}
			case "dispose":
				if err := f.DeleteAccount(ctx, "1"); err != nil {
					t.Fatal(err)
				}
			case "missing":
				if _, err := f.db.ExecContext(ctx, "DELETE FROM lukk_families WHERE id=?", c.Family); err != nil {
					t.Fatal(err)
				}
			}
			read, err := NewWithDatabase(f.db, f.cfg)
			if err != nil {
				t.Fatal(err)
			}
			read.now = f.now
			if denied, err := read.Revoked(ctx, c.ID, c.Family); err != nil || !denied {
				t.Fatal("lost origin after removal", err)
			}
			if verified, err := read.Verify(ctx, raw); err != nil || verified != nil {
				t.Fatal("removed family accepted as external", err)
			}
			f.nowAt = f.nowAt.Add(1500 * time.Second)
			if err := read.Prune(ctx, 1); err != nil {
				t.Fatal(err)
			}
			if local, err := read.localOrigin(ctx, c.Family); err != nil || local {
				t.Fatal("stale origin not collected", err)
			}
		})
	}
}

func TestCoIssuerWithoutRevocationIdentifiers(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { c.Limits = map[string]RateLimit{"refresh": {Attempts: 1}} })
	f.register(t)
	raw := coIssued(t, f.Server, "1", "", nil)
	miss := object{"refresh_token": "missing"}
	f.call(t, 204, "POST", "/auth/logout", miss, raw, "")
	f.call(t, 429, "POST", "/auth/logout", miss, raw, "")
	f.call(t, 200, "GET", "/user", nil, raw, "")
	if err := f.RevokeAccess(t.Context(), raw); err == nil {
		t.Fatal("reported success without a revocation ID")
	}
}

func TestLongestAccessTTL(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	d := &sharedRevocations{tokens: map[string]time.Time{}, families: map[string]time.Time{}}
	f := setup(t, func(c *Config) { c.AccessTTL = 3600; c.RefreshTTL = 7200; c.Denylist = d })
	_, refresh := f.register(t)
	cfg := f.cfg
	cfg.AccessTTL = 60
	current, err := NewWithDatabase(f.db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	current.now = f.now
	f.nowAt = f.nowAt.Add(time.Second)
	if _, err := current.RotateRefreshToken(ctx, refresh); err != nil {
		t.Fatal(err)
	}
	if ttl, err := current.LongestAccessTTL(ctx); err != nil || ttl != 3600 {
		t.Fatal("lost longer lifetime", ttl, err)
	}
	fid := str.UUID()
	if err := current.EndSession(ctx, coIssued(t, current, "1", "other", fid), nil, "caller"); err != nil {
		t.Fatal(err)
	}
	if got := d.families[fid]; !got.Equal(f.nowAt.Add(time.Duration(3600+cfg.Leeway) * time.Second)) {
		t.Fatal("family denial ends too soon", got)
	}
	cfg.Guard, cfg.Audience = "staff", "staff"
	staff, err := NewWithDatabase(f.db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	staff.now = f.now
	if ttl, err := staff.LongestAccessTTL(ctx); err != nil || ttl != 0 {
		t.Fatal("leaked guard lifetime", ttl, err)
	}
	f.nowAt = f.nowAt.Add(3598 * time.Second)
	if _, err := current.StartSession(ctx, 1, nil); err != nil {
		t.Fatal(err)
	}
	f.nowAt = f.nowAt.Add(time.Second)
	if ttl, err := current.LongestAccessTTL(ctx); err != nil || ttl != 60 {
		t.Fatal("expired lifetime retained", ttl, err)
	}
}

func TestFamilyDenialLifetimes(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	d := &sharedRevocations{tokens: map[string]time.Time{}, families: map[string]time.Time{}}
	f := setup(t, func(c *Config) { c.AccessTTL = 120; c.RefreshTTL = 3600; c.Denylist = d })
	raw, _ := f.register(t)
	first := f.verify(raw).Family
	if err := f.RevokeSession(ctx, first); err != nil {
		t.Fatal(err)
	}
	if !d.families[first].Equal(f.nowAt.Add(time.Duration(120+f.cfg.Leeway) * time.Second)) {
		t.Fatal("single revocation did not use the access lifetime")
	}
	pair, err := f.StartSession(ctx, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	second := f.verify(pair.AccessToken).Family
	fid := str.UUID()
	if err := f.RevokeAllSessions(ctx, coIssued(t, f.Server, "1", "longer", fid)); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{second, fid} {
		if !d.families[id].Equal(f.nowAt.Add(time.Duration(600+f.cfg.Leeway) * time.Second)) {
			t.Fatal("bulk revocation missed the longer presented lifetime")
		}
	}
}

func TestInvalidIssuanceLifetime(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	for _, tc := range []struct {
		name string
		ttl  int64
	}{{"zero", 0}, {"negative", -5}} {
		t.Run(tc.name, func(t *testing.T) {
			f.cfg.AccessTTL = tc.ttl
			ctx := t.Context()
			q := request{Server: f.Server}
			err := q.withTransaction(ctx, func() error { return q.recordIssuance(&family{ID: "invalid", GuardName: "api"}) })
			if err == nil {
				t.Fatal("invalid lifetime accepted")
			}
			if exists, err := f.localOrigin(ctx, "invalid"); err != nil || exists {
				t.Fatal("recorded an invalid lifetime", err)
			}
		})
	}
}
