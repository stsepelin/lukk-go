//go:build integration && conformance

package lukk

import (
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/db"
)

// Each observation from AccountDeletionMultiGuardTest gets a fresh Laravel
// application with independent host tables and the same external subject.
func replayGuardCase(t *testing.T, op string) any {
	t.Helper()
	client, staff, _, _ := installedHostGuards(t)
	ctx := client.Context()
	api := From(ctx)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	uid, err := api.resolveSubject(ctx, "1")
	must(err)
	aid, err := staff.resolveSubject(ctx, "1")
	must(err)
	export := func() object {
		data, err := api.ExportAccount(ctx, "1")
		must(err)
		return data
	}
	switch op {
	case "guardErase":
		must(api.DeleteAccount(ctx, "1"))
		counts := []int{}
		for _, name := range []string{"host_members", "host_admins", "lukk_tokens"} {
			count, err := db.Table(name).Count(ctx)
			must(err)
			counts = append(counts, count)
		}
		return counts
	case "guardSessions":
		_, err = staff.StartSession(ctx, aid, nil)
		must(err)
		return len(export()["sessions"].([]object))
	case "guardLocks":
		now := time.Now().Unix()
		for guard, id := range map[string]int64{"api": uid, "admin": aid} {
			key := LockoutSubject{Guard: guard, UserID: id, Purpose: guardPurpose(guard, "confirm")}
			must(api.cfg.Lockouts.RecordFailure(ctx, key, models.Lockout{Attempts: 1, FirstFailed: &now, LastFailed: now}))
		}
		return len(export()["lockouts"].([]object))
	}
	save := func(s *Server, user int64, id string) bool {
		ok, err := s.cfg.Passkeys.Store(s.passkeyContext(ctx), models.Passkey{ID: id, UserID: user, Credential: []byte("cose")})
		must(err)
		return ok
	}
	found := func(s *Server, id string) bool {
		_, err := s.cfg.Passkeys.FindByCredentialID(s.passkeyContext(ctx), id)
		if errors.Is(err, sql.ErrNoRows) {
			return false
		}
		must(err)
		return true
	}
	if !save(staff, aid, "admin-cred") {
		t.Fatal("missing admin credential")
	}
	switch op {
	case "guardLookup":
		own, foreign := found(staff, "admin-cred"), found(api, "admin-cred")
		ids, err := api.cfg.Passkeys.CredentialIDsFor(api.passkeyContext(ctx), aid)
		must(err)
		deleted, err := api.cfg.Passkeys.Delete(api.passkeyContext(ctx), aid, "admin-cred")
		must(err)
		return []any{own, foreign, len(ids), deleted, found(staff, "admin-cred")}
	case "guardDuplicate":
		return []bool{found(api, "admin-cred"), !save(api, uid, "admin-cred")}
	default:
		if !save(api, uid, "user-cred") {
			t.Fatal("missing user credential")
		}
		var keys []string
		for _, key := range export()["passkeys"].([]object) {
			keys = append(keys, key["credential_id"].(string))
		}
		must(api.DeleteAccount(ctx, "1"))
		return []any{keys, found(api, "user-cred"), found(staff, "admin-cred")}
	}
}
