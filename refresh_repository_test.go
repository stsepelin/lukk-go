//go:build integration

package lukk

import (
	"context"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"

	"go.laravel.com/db"
)

func TestBulkRevocationSnapshot(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		failRead  bool
		failWrite int
		empty     bool
	}{
		{name: "late arrival"},
		{name: "no sessions", empty: true},
		{name: "read failed", failRead: true},
		{name: "second batch failed", failWrite: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fault := errors.New("revocation interrupted")
			reads, writes := 0, 0
			d := failureDatabase(t, func(query string, _ []driver.NamedValue) error {
				query = strings.ToLower(query)
				if strings.Contains(query, "lukk_families") {
					switch {
					case strings.HasPrefix(query, "select"):
						reads++
						if tc.failRead {
							return fault
						}
					case strings.HasPrefix(query, "update"):
						writes++
						if tc.failWrite == writes {
							return fault
						}
					}
				}
				return nil
			})
			ctx := d.Context(t.Context())
			run := func(query string) {
				t.Helper()
				if _, err := db.Exec(ctx, query); err != nil {
					t.Fatal(err)
				}
			}
			run("INSERT INTO lukk_users(id, password, handle) VALUES(1, X'01', 'one'), (2, X'02', 'two')")
			if !tc.empty {
				run(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<501)
					INSERT INTO lukk_families(id,user_id,guard_name,created,expires,amr)
					SELECT 'active-' || i,1,'api',1,999,'pwd' FROM n`)
				run(`INSERT INTO lukk_families(id,user_id,guard_name,created,expires,amr) VALUES
					('7e04cb25-bc04-4790-8216-eb12bd21f9e3',1,'api',1,999,'pwd'),('other',2,'api',1,999,'pwd'),('staff',1,'staff',1,999,'pwd')`)
				run(`CREATE TRIGGER new_session BEFORE UPDATE ON lukk_families WHEN OLD.id='active-1'
					BEGIN INSERT INTO lukk_families(id,user_id,guard_name,created,expires,amr)
					VALUES('late',1,'api',2,999,'pwd'); END`)
			}
			err := db.Transaction(ctx, func(ctx context.Context) error {
				return (DatabaseRefreshTokens{}).RevokeUserFamilies(ctx, "api", 1, "7e04cb25-bc04-4790-8216-eb12bd21f9e3", 2)
			})
			if reads != 1 {
				t.Fatalf("%d reads, want one", reads)
			}
			if tc.failRead || tc.failWrite != 0 {
				if !errors.Is(err, fault) {
					t.Fatal("failed to propagate error", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if tc.empty || tc.failRead {
				if writes != 0 {
					t.Fatal("unexpected revocation write")
				}
				return
			}
			if writes != 2 {
				t.Fatalf("got %d updates, want two batches", writes)
			}
			active, err := db.SelectOne[int](ctx, "SELECT count(*) FROM lukk_families WHERE revoked IS NULL")
			if err != nil {
				t.Fatal(err)
			}
			if tc.failWrite > 0 {
				if active != 504 {
					t.Fatal("partial revocation survived rollback", active)
				}
				return
			}
			if active != 4 {
				t.Fatal("wrong number of unrevoked sessions", active)
			}
			wrong, err := db.SelectOne[int](ctx, "SELECT count(*) FROM lukk_families WHERE revoked IS NULL AND id LIKE 'active-%'")
			if err != nil || wrong != 0 {
				t.Fatal("targeted sessions still live", wrong, err)
			}
		})
	}
}

func TestSessionRevocationException(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, id string
		keep     bool
	}{
		{"unrecognized", "keep", false},
		{"uuid", "7e04cb25-bc04-4790-8216-eb12bd21f9e3", true},
		{"legacy", secret(), true},
	} {
		for _, shared := range []bool{false, true} {
			name := "database"
			if shared {
				name = "shared"
			}
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				f := setup(t, nil)
				f.register(t)
				if shared {
					f.cfg.Denylist = newSessionDenylist()
				}
				ctx := f.db.Context(t.Context())
				if err := f.cfg.RefreshTokens.CreateFamily(ctx, family{ID: tc.id, UserID: 1, GuardName: f.GuardName(), Created: f.nowAt.Unix(), Expires: f.nowAt.Unix() + 600}); err != nil {
					t.Fatal(err)
				}
				if err := f.RevokeSessions(ctx, 1, tc.id); err != nil {
					t.Fatal(err)
				}
				kept, err := db.SelectOne[bool](ctx, "SELECT revoked IS NULL FROM lukk_families WHERE id=?", tc.id)
				if err != nil || kept != tc.keep {
					t.Fatalf("kept=%t, want %t (%v)", kept, tc.keep, err)
				}
			})
		}
	}
}
