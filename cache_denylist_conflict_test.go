package lukk

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"go.laravel.com/cache"
)

// Simulate another writer repeatedly winning the same compare-and-swap.
type contendedCache struct {
	*cache.MemoryStore
	delay         time.Duration
	writes, reads int
}

func (s *contendedCache) Get(ctx context.Context, key string) ([]byte, error) {
	s.reads++
	time.Sleep(s.delay)
	return s.MemoryStore.Get(ctx, key)
}
func (s *contendedCache) CompareAndSwap(context.Context, string, []byte, []byte, time.Duration) (bool, error) {
	s.writes++
	return false, nil
}

func TestCacheDenylistContention(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		s := &contendedCache{MemoryStore: cache.NewMemoryStore()}
		d, err := NewCacheDenylist(s, "api")
		if err != nil {
			t.Fatal(err)
		}
		if err := d.RevokeToken(ctx, "overflow", time.Now().AddDate(400, 0, 0)); err == nil || s.writes != 0 {
			t.Fatal("cache received an overflowing duration", err)
		}
		s.reads = 0
		s.delay = time.Second
		if err := d.RevokeToken(ctx, "short", time.Now().Add(time.Second)); err != nil || s.writes != 0 {
			t.Fatal("cache received an expired revocation", err)
		}
		if s.reads != 1 {
			t.Fatal("retried expired marker", s.reads)
		}
		s.delay = 0
		if err := d.RevokeFamily(ctx, "busy", time.Now().Add(time.Minute)); err == nil || s.writes != 16 {
			t.Fatalf("expected a bounded retry followed by an error, got %d attempts and %v", s.writes, err)
		}
	})
}

type countingCache struct {
	*cache.MemoryStore
	writes, reads int
}

func (s *countingCache) Get(ctx context.Context, key string) ([]byte, error) {
	s.reads++
	return s.MemoryStore.Get(ctx, key)
}
func (s *countingCache) CompareAndSwap(ctx context.Context, key string, old, next []byte, ttl time.Duration) (bool, error) {
	s.writes++
	return s.MemoryStore.CompareAndSwap(ctx, key, old, next, ttl)
}

func TestCacheDenylistDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &countingCache{MemoryStore: cache.NewMemoryStore()}
		d, err := NewCacheDenylist(store, "api")
		if err != nil {
			t.Fatal(err)
		}
		until := time.Unix(time.Now().Unix()+int64((1<<63-1)/time.Second), 0)
		for range 2 {
			if err := d.RevokeToken(t.Context(), "long", until); err != nil {
				t.Fatal(err)
			}
		}
		if store.reads != 2 {
			t.Fatal("reread completed write", store.reads)
		}
		if store.writes != 1 {
			t.Fatalf("equal deadlines caused %d writes", store.writes)
		}
	})
}
