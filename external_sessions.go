package lukk

import (
	"context"
	"strings"
	"time"

	"go.laravel.com/db"
)

func (s *Server) familyDigest(fid string) []byte {
	// This domain separator cannot occur in a UTF-8 token ID.
	return digest("\xfffid\x00" + s.guardKey(fid))
}

func (s *Server) externalRevoked(ctx context.Context, jti, fid string, now int64) (bool, error) {
	if jti == "" && fid == "" {
		return false, nil
	}
	return db.SelectOne[bool](db.Writer(ctx), `SELECT EXISTS(SELECT 1 FROM lukk_denials
		WHERE digest IN (?,?) AND expires>?)`, s.bucket(jti), s.familyDigest(fid), now)
}

// A logout reserves its marker before publishing to a shared cache. Only
// the transaction that reserved it may take the unmetered lookup. Other
// contenders must not try to upgrade a duplicate-key lock on MySQL.
func reserveDenial(ctx context.Context, key []byte, now, until int64) (bool, error) {
	expiry, err := db.SelectOne[int64](db.Writer(ctx), "SELECT COALESCE(MAX(expires),0) FROM lukk_denials WHERE digest=?", key)
	if err != nil || expiry > now {
		return false, err
	}
	// The expired row may still be awaiting pruning. Only replace it if
	// another logout has not already renewed it since our read.
	if expiry != 0 {
		n, err := db.Table("lukk_denials").Where("digest", "=", key).Where("expires", "<=", now).Update(ctx, db.Values{"expires": until})
		if err != nil || n == 1 {
			return n == 1, err
		}
		// Pruning may have removed it between the read and update.
	}
	n, err := db.Table("lukk_denials").InsertOrIgnore(ctx, db.Values{"digest": key, "expires": until})
	return n == 1, err
}

// Explicit revocations may extend a marker but never shorten it.
func recordDenial(ctx context.Context, key []byte, until int64) error {
	query := "INSERT INTO lukk_denials(digest,expires) VALUES(?,?) ON CONFLICT(digest) DO UPDATE SET expires=? WHERE lukk_denials.expires<?"
	if dialect := db.From(ctx).Dialect(); dialect == db.MySQL || dialect == db.MariaDB {
		query = "INSERT INTO lukk_denials(digest,expires) VALUES(?,?) ON DUPLICATE KEY UPDATE expires=IF(expires<?,?,expires)"
	}
	_, err := db.Exec(ctx, query, key, until, until, until)
	return err
}

// Keep the same lock order as logout when the shared cache is backed by
// this database. An unsuccessful publication rolls back the local marker.
func (s *Server) storeDenial(ctx context.Context, key []byte, until int64, publish func(context.Context) error) error {
	ctx = s.db.Within(ctx).Context(ctx)
	if s.cfg.Denylist == nil {
		return recordDenial(ctx, key, until)
	}
	return db.Transaction(ctx, func(ctx context.Context) error {
		if err := recordDenial(ctx, key, until); err != nil {
			return err
		}
		return publish(ctx)
	})
}

func (s *Server) denyExternalFamily(ctx context.Context, fid string, expires int64) error {
	until, err := s.familyDeadline(ctx, expires)
	if err != nil {
		return err
	}
	return s.storeDenial(ctx, s.familyDigest(fid), until, func(ctx context.Context) error {
		return s.cfg.Denylist.RevokeFamily(ctx, fid, time.Unix(until, 0))
	})
}

func (s *Server) spendExternal(ctx context.Context, c *claims) (bool, error) {
	return retrySnapshot(ctx, s.db, func() (bool, error) {
		return db.TransactionValue(s.db.Context(ctx), func(ctx context.Context) (bool, error) {
			now := s.now().Unix()
			key, until := s.bucket(c.ID), c.ExpiresAt.Unix()+s.cfg.Leeway
			if until <= now {
				return false, nil
			}
			if c.Family != "" {
				if c.ID != "" {
					denied, err := db.SelectOne[bool](db.Writer(ctx), "SELECT EXISTS(SELECT 1 FROM lukk_denials WHERE digest=? AND expires>?)", key, now)
					if err != nil || denied {
						return false, err
					}
				}
				key = s.familyDigest(c.Family)
				var err error
				until, err = s.familyDeadline(ctx, c.ExpiresAt.Unix())
				if err != nil {
					return false, err
				}
			}
			spent, err := reserveDenial(ctx, key, now, until)
			if err != nil {
				return false, snapshotRead{err}
			}
			if !spent || s.cfg.Denylist == nil {
				return spent, nil
			}
			if c.Family != "" {
				return true, s.cfg.Denylist.RevokeFamily(ctx, c.Family, time.Unix(until, 0))
			}
			return true, s.cfg.Denylist.RevokeToken(ctx, c.ID, time.Unix(until, 0))
		})
	})
}

// An external bearer still resolves to a real account. It has no refresh
// row to claim, rotate or list. Recheck revocation after locking the user.
func (q *request) loadExternalSession() (bool, error) {
	c := q.claims
	if denied, err := q.deniedByStore(q.tx.ctx, c.ID, c.Family); err != nil || denied {
		return false, err
	}
	q.now = q.Server.now().Unix()
	if c.ExpiresAt.Unix()+q.cfg.Leeway <= q.now {
		return false, nil
	}
	denied, err := q.externalRevoked(q.tx.ctx, c.ID, c.Family, q.now)
	return !denied && err == nil, err
}

// Only a family loaded from the local repository may be spared in a
// bulk revocation. Never compare a co-issuer's opaque ID to a local key.
func (q *request) localFamily() string {
	if q.f == nil {
		return ""
	}
	return q.f.ID
}

// Share the same behavior between HTTP and the direct session actions.
func (q *request) revokeFromSession(keepCurrent bool) (*AuthError, error) {
	fid := q.claims.Family
	if keepCurrent && fid == "" {
		msg := "This token names no session, so there are no other sessions to revoke."
		if !q.cfg.DisableLogoutAll {
			path := "/" + strings.Trim(q.cfg.Path+"/sessions", "/")
			if q.r != nil {
				path = strings.TrimSuffix(strings.TrimSuffix(q.r.URL.Path, "/"), "/others")
			}
			msg += " Use DELETE " + path + " to revoke every session, including this one."
		}
		return &AuthError{Status: 409, Message: msg}, nil
	}
	if keepCurrent {
		return nil, q.revokeFamilies(q.localFamily())
	}
	if q.f == nil && (fid != "" || q.claims.ID != "") {
		var err error
		if fid == "" {
			err = q.denyAccess(q.tx.ctx, q.claims)
		} else {
			err = q.denyExternalFamily(q.tx.ctx, fid, q.claims.ExpiresAt.Unix())
		}
		if err != nil {
			return nil, err
		}
	}
	return nil, q.revokeFamilies("")
}
