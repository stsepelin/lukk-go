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
	delay  time.Duration
	writes int
}

func (s *contendedCache) Get(ctx context.Context, key string) ([]byte, error) {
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
		s.delay = 2 * time.Second
		if err := d.RevokeToken(ctx, "short", time.Now().Add(time.Second)); err != nil || s.writes != 0 {
			t.Fatal("cache received an expired revocation", err)
		}
		s.delay = 0
		if err := d.RevokeFamily(ctx, "busy", time.Now().Add(time.Minute)); err == nil || s.writes != 16 {
			t.Fatalf("expected a bounded retry followed by an error, got %d attempts and %v", s.writes, err)
		}
	})
}
