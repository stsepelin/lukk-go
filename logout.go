package lukk

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	"go.laravel.com/web"
)

// Log out even when the access token has expired. Only a live, newly
// revoked bearer authorizes unmetered lookups. A revoked bearer cannot
// be replayed to bypass the miss budget.
func logout(q *request) (*web.Response, error) {
	res := web.NoContent()
	var body string
	if q.json {
		body = q.field("refresh_token")
	}
	cookie := q.cookieToken()
	until, err := q.endSession(q.r, []string{body, cookie})
	if until != 0 {
		return q.tooMany("logout", until), nil
	}
	if cookie != "" {
		q.refreshCookie = q.cookie("", 1)
	}
	return res, err
}

// LogoutRateLimitError is returned after too many unproductive lookups.
type LogoutRateLimitError struct{ RetryAfter time.Duration }

func (*LogoutRateLimitError) Error() string { return "too many logout attempts" }

// EndSession spends a bearer separately, then revokes up to two distinct
// refresh secrets (body and cookie). Supply a stable, trusted caller key.
func (s *Server) EndSession(ctx context.Context, access string, refreshTokens []string, caller string) error {
	if caller == "" || len(refreshTokens) > 2 {
		return errors.New("expected a caller and at most two refresh tokens")
	}
	q := request{Server: s, caller: caller, now: s.now().Unix()}
	spent, err := q.spendBearer(ctx, access)
	if err != nil {
		return err
	}
	q.spentBearer = spent
	until, err := q.endSession(ctx, refreshTokens)
	if err != nil {
		return err
	}
	if until != 0 {
		return &LogoutRateLimitError{RetryAfter: time.Duration(max(1, until-q.now)) * time.Second}
	}
	return nil
}

func (q *request) endSession(ctx context.Context, raw []string) (int64, error) {
	// Bearer revocation has already committed. Repeat only the refresh
	// lookup if a competing logout invalidated its snapshot before writes.
	return retrySnapshot(ctx, q.db, func() (int64, error) {
		var until int64
		err := q.withTransaction(ctx, func() error {
			var err error
			until, err = q.revokePresented(raw)
			return err
		})
		return until, err
	})
}

func (q *request) revokePresented(raw []string) (int64, error) {
	var hashes [][]byte
	for n, value := range raw {
		if value != "" && !slices.Contains(raw[:n], value) {
			hashes = append(hashes, q.refreshDigest(value))
		}
	}
	if len(hashes) == 0 {
		return 0, nil
	}
	metered := !q.spentBearer
	var key string
	if metered {
		key = "logout:" + q.ip()
		if until, err := q.reserveLimit(q.tx, key, 30, 0); err != nil || until != 0 {
			return until, err
		}
	}
	// Sort the families so requests with reversed body and cookie tokens
	// acquire row locks in the same order.
	type presented struct {
		fid   string
		owner int64
		hash  []byte
	}
	var tokens []presented
	for _, hash := range hashes {
		snapshot, _, err := q.cfg.RefreshTokens.FindByHash(q.tx.ctx, q.cfg.Guard, hash)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return 0, err
		}
		tokens = append(tokens, presented{snapshot.ID, snapshot.UserID, hash})
	}
	slices.SortStableFunc(tokens, func(a, b presented) int { return strings.Compare(a.fid, b.fid) })
	// Acquire every lock before publishing the first revocation. A newer
	// second family can invalidate the whole transaction on MariaDB.
	type revocation struct {
		id    string
		owner int64
		reuse bool
	}
	var pending []revocation
	for _, token := range tokens {
		family, err := q.cfg.RefreshTokens.FindFamilyForUpdate(q.tx.ctx, q.cfg.Guard, token.fid)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return 0, snapshotRead{err}
		}
		if family.Revoked != nil || len(pending) > 0 && pending[len(pending)-1].id == family.ID {
			continue
		}
		parent, err := q.cfg.RefreshTokens.FindForUpdate(q.tx.ctx, token.hash)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return 0, snapshotRead{err}
		}
		if family.GuardName != q.cfg.Guard || family.ID != token.fid || family.UserID != token.owner || parent.Family != family.ID {
			continue
		}
		reuse := rotationFailure(q.now, family.Expires, parent.Rotated, false, q.cfg.Grace) == "reuse"
		pending = append(pending, revocation{family.ID, family.UserID, reuse})
	}
	for _, family := range pending {
		if err := q.revokeFamily(family.id); err != nil {
			return 0, err
		}
		if family.reuse {
			q.record(Event{Kind: RefreshTokenReused, FamilyID: family.id, UserID: family.owner})
		}
	}
	misses := len(hashes) - len(pending)
	if metered && misses > 0 {
		if err := q.charge(key, misses); err != nil {
			return 0, err
		}
	}
	return 0, nil
}

// Logout accepts a signed token from a co-issuer even when it lacks a local
// session. A JTI-only token can revoke itself, never a local family.
func (q *request) spendBearer(ctx context.Context, access string) (bool, error) {
	c, err := q.verifyAccess(ctx, access, false)
	if err != nil || c == nil {
		return false, err
	}
	// A co-issued bearer without either identifier cannot be revoked
	// and must never buy an unmetered lookup.
	if c.ID == "" && c.Family == "" {
		return false, nil
	}
	if c.external {
		return q.spendExternal(ctx, c)
	}
	id, err := q.resolveSubject(q.db.Writer().Context(ctx), c.Subject)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if q.cfg.Denylist == nil {
		return q.cfg.RefreshTokens.SpendBearer(q.db.Context(ctx), q.cfg.Guard, c.Family, id, q.bucket(c.ID), q.now)
	}
	var spent bool
	err = q.withTransaction(ctx, func() error {
		var err error
		spent, err = q.cfg.RefreshTokens.SpendBearer(q.tx.ctx, q.cfg.Guard, c.Family, id, q.bucket(c.ID), q.now)
		if err != nil || !spent {
			return err
		}
		return q.publishRevocation(q.tx.ctx, c.Family, c.ExpiresAt.Unix())
	})
	return spent && err == nil, err
}
