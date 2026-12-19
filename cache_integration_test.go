//go:build integration

package lukk

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"go.laravel.com/cache"
	"go.laravel.com/db"
)

func checkDatabaseDenylist(t *testing.T, d *db.DB) *CacheDenylist {
	t.Helper()
	ctx := d.Context(t.Context())
	if err := cache.CreateTables(ctx); err != nil {
		t.Fatal(err)
	}
	store := cache.NewDatabaseStore(d, "cache", d, "cache_locks")
	denies, err := NewCacheDenylist(store, "app-api")
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewCacheDenylist(store, "app-API")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, ttl := range []time.Duration{time.Minute, time.Hour, time.Minute} {
		if err := denies.RevokeFamily(ctx, "shared-id", now.Add(ttl)); err != nil {
			t.Fatal(err)
		}
	}
	if ok, err := denies.Revoked(ctx, "", "shared-id"); err != nil || !ok {
		t.Fatal("missing family revocation", err)
	}
	if ok, err := other.Revoked(ctx, "", "shared-id"); err != nil || ok {
		t.Fatal("revocation crossed namespace", err)
	}
	if ok, err := denies.Revoked(ctx, "shared-id", ""); err != nil || ok {
		t.Fatal("family and token markers collided", err)
	}
	return denies
}

func TestCacheDenylistVerifier(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := setup(t, func(c *Config) { c.SigningKey = key; c.NoLeeway = true })
	f.cfg.Denylist = checkDatabaseDenylist(t, f.db)
	read, err := NewCacheDenylist(cache.NewDatabaseStore(f.db, "cache", f.db, "cache_locks"), "app-api")
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]any{"default": &key.PublicKey}
	for _, bad := range []time.Duration{-time.Second, time.Millisecond, 301 * time.Second} {
		if _, err := NewVerifierWithLeeway(f.cfg.Issuer, f.cfg.Audience, keys, read, bad); err == nil {
			t.Fatal("invalid leeway accepted")
		}
	}
	v, err := NewVerifierWithLeeway(f.cfg.Issuer, f.cfg.Audience, keys, read, 0)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	raw, refresh := f.register(t)
	c, err := v.Verify(ctx, raw)
	if err != nil || c == nil {
		t.Fatal("missing initial verification", err)
	}
	v.validator.now = func() time.Time { return c.ExpiresAt.Time }
	if atExpiry, err := v.Verify(ctx, raw); err != nil || atExpiry != nil {
		t.Fatal("unexpected verifier leeway", err)
	}
	v.validator.now = time.Now
	if err := f.RevokeAccess(ctx, raw); err != nil {
		t.Fatal(err)
	}
	if got, err := v.Verify(ctx, raw); err != nil || got != nil {
		t.Fatal("ignored token revocation", err)
	}
	next, err := f.RotateRefreshToken(ctx, refresh)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := v.Verify(ctx, next.AccessToken); err != nil || got == nil {
		t.Fatal("token revocation spread to family", err)
	}
	if err := f.RevokeSessionsForSubject(ctx, c.Subject, ""); err != nil {
		t.Fatal(err)
	}
	if got, err := v.Verify(ctx, next.AccessToken); err != nil || got != nil {
		t.Fatal("ignored family revocation", err)
	}
}
