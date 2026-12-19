package lukk

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"go.laravel.com/cache"
)

type testCache struct {
	*cache.MemoryStore
	err     error
	batches int
}

func (s *testCache) GetMany(ctx context.Context, keys []string) ([][]byte, error) {
	s.batches++
	if s.err != nil {
		return nil, s.err
	}
	raw := make([][]byte, len(keys))
	for i, k := range keys {
		value, err := s.Get(ctx, k)
		if err != nil {
			return nil, err
		}
		raw[i] = value
	}
	return raw, nil
}

func TestCacheDenylistConfiguration(t *testing.T) {
	for _, store := range []cache.Store{nil, (*cache.DatabaseStore)(nil), cache.NewMemoryStore(), cache.DiscardStore{}, &cache.DiscardStore{}, cache.NewFailoverStore(cache.NewMemoryStore())} {
		if _, err := NewCacheDenylist(store, "api"); err == nil {
			t.Fatalf("accepted unsafe %T", store)
		}
	}
	for _, name := range []string{"", "api:other"} {
		if _, err := NewCacheDenylist(&testCache{MemoryStore: cache.NewMemoryStore()}, name); err == nil {
			t.Fatal("invalid namespace")
		}
	}
}

func TestCacheDenylistExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &testCache{MemoryStore: cache.NewMemoryStore()}
		d, err := NewCacheDenylist(store, "api")
		if err != nil {
			t.Fatal(err)
		}
		ctx := t.Context()
		check := func(token, family string, want bool) {
			t.Helper()
			if got, err := d.Revoked(ctx, token, family); err != nil || got != want {
				t.Fatalf("revocation = %v, want %v (%v)", got, want, err)
			}
		}
		check("", "", false)
		check("token", "family", false)
		if store.batches != 1 {
			t.Fatal("expected one combined lookup")
		}
		now := time.Now()
		if err := d.RevokeToken(ctx, "", now.Add(time.Hour)); err == nil {
			t.Fatal("missing identifier")
		}
		if err := d.RevokeFamily(ctx, "token", now); err != nil {
			t.Fatal(err)
		}
		if err := d.RevokeToken(ctx, "token", now.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		check("", "token", false)
		check("token", "", true)
		var wg sync.WaitGroup
		for i := 1; i <= 12; i++ {
			wg.Go(func() {
				if err := d.RevokeToken(ctx, "token", now.Add(time.Duration(i)*time.Second)); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		time.Sleep(11 * time.Second)
		check("token", "family", true)
		time.Sleep(time.Second)
		check("token", "family", false)
		store.err = errors.New("unavailable")
		if _, err := d.Revoked(ctx, "token", "family"); !errors.Is(err, store.err) {
			t.Fatal("cache failure ignored")
		}
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if err := d.RevokeFamily(cancelled, "session", time.Now().Add(time.Hour)); !errors.Is(err, context.Canceled) {
			t.Fatal("cancellation ignored")
		}
	})
}

var _ cache.ManyStore = (*testCache)(nil)

func (*testCache) PutMany(context.Context, map[string][]byte, time.Duration) error {
	return errors.New("batch writes must not replace a longer revocation")
}

func TestTestingCacheDenylist(t *testing.T) {
	t.Parallel()
	d, err := NewTestingCacheDenylist("api")
	if err != nil {
		t.Fatal(err)
	}
	if err = d.RevokeToken(t.Context(), "token", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	other, err := NewTestingCacheDenylist("api")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		store *CacheDenylist
		want  bool
	}{{"original", d, true}, {"independent", other, false}} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := tc.store.Revoked(t.Context(), "token", ""); err != nil || got != tc.want {
				t.Errorf("revoked=%v, err=%v", got, err)
			}
		})
	}
}
