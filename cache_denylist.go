package lukk

import (
	"context"
	"encoding/hex"
	"errors"
	"reflect"
	"testing"
	"time"

	"go.laravel.com/cache"
)

// CacheDenylist shares access-token and family revocations between issuers
// and verifiers using a dedicated Laravel Go cache namespace.
type CacheDenylist struct {
	cache *cache.Cache
}

var _ RevocationStore = (*CacheDenylist)(nil)

// NewCacheDenylist requires a shared, strongly consistent store that retains
// entries until expiry. Use a different namespace per application and guard.
// The adapter supplies its own key prefix and never memoizes a cache miss.
func NewCacheDenylist(store cache.Store, namespace string) (*CacheDenylist, error) {
	return newCacheDenylist(store, namespace, false)
}

// NewTestingCacheDenylist creates a fresh, process-local revocation store
// for a Go test binary. Share the result between the test issuer and verifier.
// NewCacheDenylist always requires a shared store, including during tests.
func NewTestingCacheDenylist(namespace string) (*CacheDenylist, error) {
	return newCacheDenylist(cache.NewMemoryStore(), namespace, testing.Testing())
}

func newCacheDenylist(store cache.Store, namespace string, allowMemory bool) (*CacheDenylist, error) {
	if !guardName.MatchString(namespace) {
		return nil, errors.New("invalid revocation namespace")
	}
	switch store.(type) {
	case *cache.MemoryStore:
		if !allowMemory {
			return nil, errors.New("revocations require a shared persistent cache store")
		}
	case nil, cache.DiscardStore, *cache.DiscardStore, *cache.FailoverStore:
		return nil, errors.New("revocations require a shared persistent cache store")
	}
	if v := reflect.ValueOf(store); v.Kind() == reflect.Pointer && v.IsNil() {
		return nil, errors.New("missing revocation store")
	}
	// Hex preserves case distinctions even on case-insensitive database stores.
	prefix := "lukk:dl:" + hex.EncodeToString([]byte(namespace)) + ":"
	return &CacheDenylist{cache: cache.New(store, prefix)}, nil
}

func denyKey(kind, id string) string {
	return kind + ":" + hex.EncodeToString(digest(id))
}

// Revoked checks both identifiers in one batch when supported by the store.
func (d *CacheDenylist) Revoked(ctx context.Context, tokenID, familyID string) (bool, error) {
	var keys []string
	if tokenID != "" {
		keys = append(keys, denyKey("jti", tokenID))
	}
	if familyID != "" {
		keys = append(keys, denyKey("fid", familyID))
	}
	if len(keys) == 0 {
		return false, nil
	}
	entries, err := d.cache.Many[int64](ctx, keys...)
	return len(entries) != 0, err
}

func (d *CacheDenylist) RevokeToken(ctx context.Context, tokenID string, until time.Time) error {
	return d.revoke(ctx, "jti", tokenID, until)
}

func (d *CacheDenylist) RevokeFamily(ctx context.Context, familyID string, until time.Time) error {
	return d.revoke(ctx, "fid", familyID, until)
}

func (d *CacheDenylist) revoke(ctx context.Context, kind, id string, until time.Time) error {
	if id == "" {
		return errors.New("missing revocation ID")
	}
	if !until.After(time.Now()) {
		return nil
	}
	// Cache TTLs can have whole-second precision. Round up and keep the
	// absolute deadline in the marker so retries can only extend it.
	deadline := until.Unix()
	if until.Nanosecond() != 0 {
		deadline++
	}
	key := denyKey(kind, id)
	for range 16 {
		if err := ctx.Err(); err != nil {
			return err
		}
		current, found, err := d.cache.Get[int64](ctx, key)
		if err != nil || found && current >= deadline {
			return err
		}
		var old any
		if found {
			old = current
		}
		remaining := deadline - time.Now().Unix()
		if remaining <= 0 {
			return nil
		}
		if remaining > int64((1<<63-1)/time.Second) {
			return errors.New("revocation lifetime exceeds cache range")
		}
		swapped, err := d.cache.CompareAndSwap(ctx, key, old, deadline, time.Duration(remaining)*time.Second)
		if err != nil || swapped {
			return err
		}
	}
	return errors.New("could not persist revocation after repeated cache conflicts")
}
