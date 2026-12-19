package lukk

import (
	"context"
	"errors"
	"regexp"

	"go.laravel.com/db"
)

// A co-issuer can use exactly the same ID format as the local issuer.
// Keep origin information independent of the account and refresh rows so
// erasing an account cannot turn an old local bearer into an external one.
var possibleLocalID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,43}$`)

func (s *Server) localOrigin(ctx context.Context, fid string) (bool, error) {
	if !possibleLocalID.MatchString(fid) {
		return false, nil
	}
	// Include all guards. A local token on another guard still has to
	// pass that guard's repository, owner and grant checks.
	return db.SelectOne[bool](s.db.Within(ctx).Writer().Context(ctx),
		"SELECT EXISTS(SELECT 1 FROM lukk_issuance WHERE family=?)", fid)
}

// One row per family and lifetime. Rotation renews that lifetime without
// racing an instance still issuing tokens under the old configuration.
// The maximum supported clock skew is 300 seconds, even after reconfiguration.
func (q *request) recordIssuance(f *family) error {
	ttl := q.cfg.AccessTTL
	// An invalid lifetime must neither produce an issuance record nor let
	// the surrounding mint commit without an origin marker.
	if ttl <= 0 {
		return errors.New("issuance requires a positive access lifetime")
	}
	exp := q.now + ttl
	row := db.Values{
		"family": f.ID, "guard_name": q.cfg.Guard, "lifetime": ttl,
		"access_until": exp, "expires": max(f.Expires, exp+300),
	}
	_, err := db.Table("lukk_issuance").UpsertSet(q.tx.ctx, []db.Values{row},
		[]string{"family", "lifetime"}, db.Values{
			"access_until": db.Raw("CASE WHEN lukk_issuance.access_until < ? THEN ? ELSE lukk_issuance.access_until END", exp, exp),
			"expires":      db.Raw("CASE WHEN lukk_issuance.expires < ? THEN ? ELSE lukk_issuance.expires END", row["expires"], row["expires"]),
		})
	return err
}

// LongestAccessTTL reports the longest still-live lifetime minted by this
// guard on its writer. A guard with no live mints returns zero.
func (s *Server) LongestAccessTTL(ctx context.Context) (int64, error) {
	return db.SelectOne[int64](s.db.Within(ctx).Writer().Context(ctx),
		"SELECT COALESCE(MAX(lifetime),0) FROM lukk_issuance WHERE guard_name=? AND access_until>?", s.cfg.Guard, s.now().Unix())
}

func (s *Server) familyDeadline(ctx context.Context, expires int64) (int64, error) {
	longest, err := s.LongestAccessTTL(ctx)
	if err != nil {
		return 0, err
	}
	return max(s.now().Unix()+max(longest, s.cfg.AccessTTL), expires) + s.cfg.Leeway, nil
}
