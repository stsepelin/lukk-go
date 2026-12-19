package lukk

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/db"
	"go.laravel.com/web"
)

func iso(at *int64) any {
	if at == nil {
		return nil
	}
	return time.Unix(*at, 0).UTC().Format("2006-01-02T15:04:05-07:00")
}

func exportAccount(q *request) (*web.Response, error) {
	data, err := q.export()
	if err != nil {
		return nil, err
	}
	return web.JSON(data), nil
}

// ExportAccount reads a subject's Lukk data for trusted application code.
// The caller is responsible for authorization and any required step-up.
func (s *Server) ExportAccount(ctx context.Context, subject string) (map[string]any, error) {
	q := request{Server: s}
	var data object
	err := q.withAccount(ctx, 0, subject, func() error {
		var err error
		data, err = q.export()
		return err
	})
	if err != nil {
		return nil, err
	}
	return data, nil
}

func (q *request) export() (object, error) {
	sessions, err := q.sessions()
	if err != nil {
		return nil, err
	}
	locks, err := q.lockouts()
	if err != nil {
		return nil, err
	}
	keys, err := q.exportPasskeys()
	if err != nil {
		return nil, err
	}
	counts, err := q.recoveryCounts()
	if err != nil {
		return nil, err
	}
	pending, err := q.resetRequestSummary()
	if err != nil {
		return nil, err
	}
	return object{
		"account":      object{"id": q.identity().publicID(), "identifier": q.a.loginIdentifier},
		"generated_at": iso(&q.now), "sessions": sessions, "passkeys": keys, "lockouts": locks, "password_reset": pending,
		"two_factor": object{"enabled": len(q.a.totp) != 0 && q.a.confirmed != nil, "pending": len(q.a.totp) != 0 && q.a.confirmed == nil, "confirmed_at": iso(q.a.confirmed), "recovery_codes_remaining": counts.Remaining},
	}, nil
}

// A retained reset request is part of the account history even after
// redemption expires. Pruning or consuming the link removes the record.
func (q *request) resetRequestSummary() (any, error) {
	ctx, err := q.tx.resetContext()
	if err != nil {
		return nil, err
	}
	requested, err := q.cfg.ResetTokens.RequestedAt(ctx, q.a.id, digest(q.a.email))
	if err != nil || requested == nil {
		return nil, err
	}
	return object{"requested_at": iso(requested)}, nil
}

// Keep the export independent of credential decryption. A replacement
// repository may return additional fields, so project only the public metadata.
func (q *request) exportPasskeys() ([]object, error) {
	keys, err := q.storedSummaries()
	if err != nil {
		return nil, err
	}
	items := make([]object, 0, len(keys))
	for _, key := range keys {
		items = append(items, object{"credential_id": key.ID, "name": key.Name, "created_at": iso(key.Created), "last_used_at": iso(key.LastUsed), "aaguid": key.AAGUID, "transports": key.Transports})
	}
	return items, nil
}

// RefreshTokensForSubject returns one metadata record per retained refresh
// token in this guard, including rotated and revoked tokens. Authorize the
// subject first. A family-only repository cannot provide individual rows.
func (s *Server) RefreshTokensForSubject(ctx context.Context, subject string) ([]models.SessionRecord, error) {
	history, ok := s.cfg.RefreshTokens.(RefreshHistoryRepository)
	if !ok {
		return nil, errors.New("refresh repository does not support token history")
	}
	q := request{Server: s}
	var rows []models.SessionRecord
	err := q.withAccount(ctx, 0, subject, func() error {
		var err error
		rows, err = q.tokenHistory(history)
		return err
	})
	if err != nil {
		return nil, err
	}
	return rows, nil
}

func (q *request) tokenHistory(history RefreshHistoryRepository) ([]models.SessionRecord, error) {
	rows, err := history.HistoryForUser(q.tx.ctx, q.cfg.Guard, q.a.id)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if row.GuardName != q.cfg.Guard || row.UserID != q.a.id || row.ID == "" {
			return nil, errors.New("session repository returned another account")
		}
	}
	return rows, nil
}

func (q *request) sessionHistory() ([]models.SessionRecord, error) {
	if history, ok := q.cfg.RefreshTokens.(RefreshHistoryRepository); ok {
		return q.tokenHistory(history)
	}
	families, err := q.tx.families(q.a.id)
	if err != nil {
		return nil, err
	}
	rows := make([]models.SessionRecord, 0, len(families))
	for _, f := range families {
		rows = append(rows, models.SessionRecord{ID: f.ID, GuardName: f.GuardName, UserID: f.UserID, Created: &f.Created, Authenticated: f.Created, Expires: f.Expires, Rotated: f.Rotated, Revoked: f.Revoked, AMR: f.AMR, AuthenticationJSON: f.AuthenticationJSON})
	}
	return rows, nil
}

func (q *request) sessions() ([]object, error) {
	rows, err := q.sessionHistory()
	if err != nil {
		return nil, err
	}
	items := make([]object, 0, len(rows))
	for _, r := range rows {
		auth := sessionAuthentication(r.AuthenticationJSON, r.AMR, r.Authenticated)
		var methods any
		if auth.Methods != nil {
			methods = auth.Methods
		}
		items = append(items, object{
			"session": r.ID, "created_at": iso(r.Created), "authenticated_at": iso(auth.AuthTime),
			"last_rotated_at": iso(r.Rotated), "revoked_at": iso(r.Revoked), "expires_at": iso(&r.Expires), "amr": methods,
		})
	}
	return items, nil
}

func deleteAccount(q *request) (*web.Response, error) {
	if _, err := q.revokeFromSession(false); err != nil {
		return nil, err
	}
	// The outer transaction must commit revocation before disposal starts.
	q.after = q.erase
	return web.NoContent(), nil
}

type erasureGuardKey struct{}

// ErasureGuard returns the guard selected by DeleteAccount. Repositories
// must use this value for guard-owned data even if the request context
// selects a different default guard. Direct calls default to "api".
func ErasureGuard(ctx context.Context) string {
	if name, ok := ctx.Value(erasureGuardKey{}).(string); ok {
		return name
	}
	return "api"
}

// DeleteAccount revokes and erases only this guard's sessions. If disposal
// deletes a shared account, sibling sessions lose their owner and cannot
// authenticate. Their history remains until expiry and pruning. Call
// only after independently authorizing disposal. A failed erasure leaves
// the initiating guard's old sessions revoked.
func (s *Server) DeleteAccount(ctx context.Context, subject string) error {
	q := request{Server: s}
	err := q.withAccount(ctx, 0, subject, func() error {
		return q.revokeFamilies("")
	})
	if err != nil {
		return err
	}
	return s.afterDatabaseCommit(ctx, q.erase)
}

func (q *request) erase(ctx context.Context) error {
	// The guard may have been bound to a caller's now-ended transaction.
	// Keep its selected pool, including when a different guard is active.
	if pool := db.From(db.Outside(q.db.Context(ctx))); pool != q.db {
		scoped := *q.Server
		scoped.db = pool
		q.Server = &scoped
	}
	previous := q.a
	return q.withTransaction(ctx, func() error {
		a, err := byID(q.tx, previous.id)
		if err != nil {
			return err
		}
		if a.subject != previous.subject || a.handle != previous.handle || a.loginIdentifier != previous.loginIdentifier || !bytes.Equal(a.password, previous.password) {
			return errors.New("account changed before erasure")
		}
		q.a = a
		p := q.identity()
		if q.claims != nil {
			p = q.principal()
		}
		return q.dispose(p)
	})
}

func (q *request) dispose(p Principal) error {
	q.tx.ctx = context.WithValue(q.tx.ctx, erasureGuardKey{}, q.cfg.Guard)
	if err := q.publish(q.tx.ctx, Event{Kind: AccountDeleting, Guard: q.cfg.Guard, UserID: q.a.id, FamilyID: p.FamilyID}); err != nil {
		return err
	}
	if err := q.forgetReset(); err != nil {
		return err
	}
	if err := q.forgetCounters(); err != nil {
		return err
	}
	if err := q.cfg.Passkeys.DeleteForUser(q.tx.ctx, q.a.id); err != nil {
		return err
	}
	// A sign-in could commit after the first revocation and before we
	// reacquired the account lock. Publish it before erasing local evidence.
	if q.cfg.Denylist != nil {
		if err := q.revokeFamilies(""); err != nil {
			return err
		}
	}
	if err := q.cfg.RefreshTokens.DeleteForUser(q.tx.ctx, q.a.id); err != nil {
		return err
	}
	var err error
	if host, ok := q.cfg.Users.(hostAccounts); ok {
		if hook := q.cfg.Hooks.DeleteUserUsing; hook != nil {
			err = hook(host.directory().context(q.tx.ctx), p)
		} else {
			err = host.deleteHost(q.tx.ctx, q.a.subject)
		}
		if err == nil {
			err = q.tx.deleteOne("DELETE FROM lukk_users WHERE id=?", q.a.id)
		}
	} else if hook := q.cfg.Hooks.DeleteUserUsing; hook != nil {
		for _, table := range []string{"lukk_challenges", "lukk_recovery", "lukk_subjects"} {
			if _, err = q.tx.Exec("DELETE FROM "+table+" WHERE user_id=?", q.a.id); err != nil {
				return err
			}
		}
		if _, err = q.tx.Exec("UPDATE lukk_users SET totp=NULL,confirmed=NULL,last_step=NULL,scope='',password=? WHERE id=?", q.dummy, q.a.id); err != nil {
			return err
		}
		err = hook(q.tx.ctx, p)
	} else {
		err = q.tx.deleteOne("DELETE FROM lukk_users WHERE id=?", q.a.id)
	}
	q.record(Event{Kind: AccountDeleted, Identifier: q.a.loginIdentifier})
	return err
}
