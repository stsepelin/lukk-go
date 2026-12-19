package lukk

import (
	"context"
	"errors"
	"strings"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/schema"
)

// PruneReport counts records removed by committed sweeps. A negative count
// means a custom repository implements the error-only maintenance contract.
type PruneReport struct {
	RefreshTokens, Lockouts, Passkeys int64
}

func (r *PruneReport) add(other PruneReport) {
	sum := func(a, b int64) int64 {
		if a < 0 || b < 0 {
			return -1
		}
		return a + b
	}
	r.RefreshTokens = sum(r.RefreshTokens, other.RefreshTokens)
	r.Lockouts = sum(r.Lockouts, other.Lockouts)
	r.Passkeys = sum(r.Passkeys, other.Passkeys)
}

// Prune sweeps local state and any separately configured reset store.
func (s *Server) Prune(ctx context.Context, days int) error {
	_, err := s.PruneWithReport(ctx, days)
	return err
}

// PruneWithReport retains revoked refresh tokens until expiry. The retention
// setting affects only unlocked counters and has a minimum of one day.
func (s *Server) PruneWithReport(ctx context.Context, days int) (PruneReport, error) {
	tx, err := s.beginLocal(ctx)
	if err != nil {
		return PruneReport{}, err
	}
	defer tx.Rollback()
	now := s.now()
	report, err := s.sweep(tx.ctx, now, max(1, days))
	if err != nil {
		return PruneReport{}, err
	}
	// The ordinary challenge sweep already includes the default store.
	if !s.cfg.usesChallengeResets() {
		resetCtx, err := tx.resetContext()
		if err != nil {
			return PruneReport{}, err
		}
		if err = s.cfg.ResetTokens.PruneExpired(resetCtx, now); err != nil {
			return PruneReport{}, err
		}
	}
	if err = tx.Commit(); err != nil {
		return PruneReport{}, err
	}
	return report, nil
}

func (s *Server) sweep(ctx context.Context, now time.Time, days int) (PruneReport, error) {
	var r PruneReport
	for _, table := range []string{"lukk_limits", "lukk_denials", "lukk_challenges"} {
		exists, err := schema.HasTable(ctx, table)
		if err != nil {
			return r, err
		}
		if exists {
			expired := db.Table(table).WhereLe("expires", now.Unix())
			if table == "lukk_challenges" {
				expired = expired.WhereGroup(func(q *db.Query) *db.Query {
					return q.WhereNe("kind", "reset").OrWhereLe("expires", resetExpiredThrough(now))
				})
			}
			if _, err := expired.Delete(ctx); err != nil {
				return r, err
			}
		}
	}
	// Dispatch only exact built-in types. A repository embedding a database
	// implementation may override the prune method and must not be bypassed.
	var err error
	switch s.cfg.RefreshTokens.(type) {
	case DatabaseRefreshTokens, *DatabaseRefreshTokens:
		r.RefreshTokens, err = pruneTokens(ctx, now.Unix())
	default:
		r.RefreshTokens = -1
		err = s.cfg.RefreshTokens.PruneExpired(ctx, now.Unix())
	}
	if err != nil {
		return r, err
	}
	// Match rotation's family-before-issuance lock order. A refresh
	// family is still live at its exact expiry second.
	if ok, err := schema.HasTable(ctx, "lukk_issuance"); err != nil {
		return r, err
	} else if ok {
		if _, err := db.Table("lukk_issuance").Where("expires", "<", now.Unix()).Delete(ctx); err != nil {
			return r, err
		}
	}
	switch s.cfg.Passkeys.(type) {
	case DatabasePasskeys, *DatabasePasskeys:
		r.Passkeys, err = pruneCredentials(ctx, s.cfg.Users)
	default:
		r.Passkeys = -1
		err = s.cfg.Passkeys.PruneOrphaned(ctx)
	}
	if err != nil {
		return r, err
	}
	before := now.AddDate(0, 0, -days).Unix()
	switch s.cfg.Lockouts.(type) {
	case DatabaseLockouts, *DatabaseLockouts:
		var policy *lockExpiry
		if s.cfg.ReleaseAfter > 0 {
			// A lock remains active through the exact release instant.
			cutoff := now.Unix() - s.cfg.ReleaseAfter
			if now.Nanosecond() != 0 {
				cutoff++
			}
			policy = &lockExpiry{s.cfg.Guard, cutoff}
		}
		r.Lockouts, err = pruneLocks(ctx, before, policy)
	default:
		r.Lockouts = -1
		err = s.cfg.Lockouts.Prune(ctx, before)
	}
	return r, err
}

// Count token rows, including spent parents, before removing their families.
// Lock the family first as rotation does. Bound each list of query parameters.
func pruneTokens(ctx context.Context, now int64) (int64, error) {
	for _, table := range []string{"lukk_families", "lukk_tokens"} {
		if ok, err := schema.HasTable(ctx, table); err != nil || !ok {
			return 0, err
		}
	}
	var total int64
	for {
		batch := db.Table("lukk_families").Where("expires", "<", now).OrderBy("id").Limit(250)
		if db.From(ctx).Dialect() != db.SQLite {
			batch = batch.LockForUpdate()
		}
		ids, err := batch.Pluck[string](ctx, "id")
		if err != nil || len(ids) == 0 {
			return total, err
		}
		n, err := db.Table("lukk_tokens").WhereIn("family", ids).Delete(ctx)
		if err != nil {
			return 0, err
		}
		deleted, err := db.Table("lukk_families").WhereIn("id", ids).Delete(ctx)
		if err != nil {
			return 0, err
		}
		if deleted != int64(len(ids)) {
			return 0, errors.New("expired family changed during pruning")
		}
		total += n
	}
}

type lockExpiry struct {
	guard  string
	before int64
}

func pruneLocks(ctx context.Context, stale int64, expiry *lockExpiry) (int64, error) {
	var total int64
	for _, table := range []string{"lukk_lockouts", "lukk_identifier_locks"} {
		exists, err := schema.HasTable(ctx, table)
		if err != nil {
			return 0, err
		}
		if !exists {
			continue
		}
		n, err := db.Table(table).WhereNull("locked").Where("last_failed", "<", stale).Delete(ctx)
		if err != nil {
			return 0, err
		}
		total += n
		if expiry == nil {
			continue
		}
		locks := db.Table(table).Where("locked", "<", expiry.before)
		if table == "lukk_identifier_locks" {
			ok, err := schema.HasColumn(ctx, table, "guard_name")
			if err != nil {
				return 0, err
			}
			if !ok {
				continue
			}
			locks = locks.Where("guard_name", "=", expiry.guard)
		} else {
			locks = locks.WhereIn("purpose", []string{guardPurpose(expiry.guard, "login"), guardPurpose(expiry.guard, "confirm"), guardPurpose(expiry.guard, "two_factor")})
		}
		n, err = locks.Delete(ctx)
		if err != nil {
			return 0, err
		}
		total += n
	}
	return total, nil
}

func pruneCredentials(ctx context.Context, users UserProvider) (int64, error) {
	for _, table := range []string{"lukk_credentials", "lukk_users"} {
		if ok, err := schema.HasTable(ctx, table); err != nil || !ok {
			return 0, err
		}
	}
	guard := PasskeyGuard(ctx)
	scoped, err := schema.HasColumn(ctx, "lukk_credentials", "guard_name")
	if err != nil || !scoped && guard != "" {
		return 0, err
	}
	// A sweep must never guess which guard owns a legacy or retired row.
	credentials := func() *db.Query {
		q := db.Table("lukk_credentials")
		if guard != "" {
			return q.WhereEq("guard_name", guard)
		}
		if scoped {
			return q.WhereNull("guard_name")
		}
		return q
	}
	total, err := credentials().WhereNotExists(db.Table("lukk_users").WhereColumn("lukk_users.id", "=", "lukk_credentials.user_id")).Delete(ctx)
	host, ok := users.(hostAccounts)
	if err != nil || !ok {
		return total, err
	}
	if linked, err := schema.HasColumn(ctx, "lukk_users", "provider_key"); err != nil || !linked {
		return total, err
	}
	n, err := pruneHostCredentials(ctx, host, credentials)
	return total + n, err
}

// Scan only links with credentials. Lock local state before native accounts,
// in the same order used by authentication. Never infer ownership from a
// public subject alone, or delete an unknown namespace.
func pruneHostCredentials(ctx context.Context, host hostAccounts, credentials func() *db.Query) (int64, error) {
	prefix := host.hostStore().namespace + ":"
	var after, total int64
	for {
		query := db.Table("lukk_users").Select("id", "provider_key").Where("id", ">", after).
			Where("provider_key", "like", prefix+"%").
			WhereExists(credentials().WhereColumn("lukk_credentials.user_id", "=", "lukk_users.id")).
			OrderBy("id").Limit(250).LockForUpdate()
		links, err := query.Get[struct {
			ID          int64
			ProviderKey string
		}](ctx)
		if err != nil || len(links) == 0 {
			return total, err
		}
		pending := make(map[string]int64, len(links))
		subjects := make([]string, 0, len(links))
		for _, link := range links {
			after = link.ID
			// LIKE can fold case or treat underscores as wildcards.
			subject, ok := strings.CutPrefix(link.ProviderKey, prefix)
			if ok && safeSubject.MatchString(subject) {
				pending[subject] = link.ID
				subjects = append(subjects, subject)
			}
		}
		if len(subjects) == 0 {
			continue
		}
		live, err := host.existingHostSubjects(ctx, subjects)
		if err != nil {
			return 0, err
		}
		for _, subject := range live {
			if _, ok := pending[subject]; !ok {
				return 0, errors.New("host primary key does not match linked subject")
			}
			delete(pending, subject)
		}
		if len(pending) > 0 {
			var ids []int64
			for _, subject := range subjects {
				if id, missing := pending[subject]; missing {
					ids = append(ids, id)
				}
			}
			n, err := credentials().WhereIn("user_id", ids).Delete(ctx)
			if err != nil {
				return 0, err
			}
			total += n
		}
	}
}
