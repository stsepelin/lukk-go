package lukk

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"strings"

	"go.laravel.com/event"
)

type EventKind string

const (
	AccountDeleting                  EventKind = "AccountDeleting"
	AccountDeleted                   EventKind = "AccountDeleted"
	AccountLocked                    EventKind = "AccountLocked"
	AccountReleased                  EventKind = "AccountReleased"
	PasskeyCloneDetected             EventKind = "PasskeyCloneDetected"
	PasskeyDeleted                   EventKind = "PasskeyDeleted"
	PasskeyRegistered                EventKind = "PasskeyRegistered"
	PasswordChanged                  EventKind = "PasswordChanged"
	RecoveryCodeUsed                 EventKind = "RecoveryCodeUsed"
	RecoveryCodesGenerated           EventKind = "RecoveryCodesGenerated"
	RefreshFamilyForked              EventKind = "RefreshFamilyForked"
	RefreshTokenReused               EventKind = "RefreshTokenReused"
	SessionUnclaimed                 EventKind = "SessionUnclaimed"
	TokenAbilityDenied               EventKind = "TokenAbilityDenied"
	TwoFactorAuthenticationConfirmed EventKind = "TwoFactorAuthenticationConfirmed"
	TwoFactorAuthenticationDisabled  EventKind = "TwoFactorAuthenticationDisabled"
)

// Event contains audit metadata. No passwords, tokens or recovery material
// are included in listener payloads.
type Event struct {
	Kind                                     EventKind
	Guard                                    string
	UserID                                   int64
	FamilyID, CredentialID, Ability, Purpose string
	LiveTokens, Remaining                    int
	Reason, Subject, Identifier, Name        string
	Required                                 []string
	RequiresAll                              bool
}

func (q *request) record(e Event) {
	e.Guard = q.cfg.Guard
	if q.a != nil && !strings.HasPrefix(e.Subject, "idn:") {
		e.UserID = q.a.id
	}
	if q.claims != nil && e.FamilyID == "" {
		e.FamilyID = q.claims.Family
	}
	switch e.Kind {
	case RefreshTokenReused:
		e.Reason = "reuse"
	case AccountLocked, AccountReleased:
		if e.Subject == "" {
			e.Subject = strconv.FormatInt(e.UserID, 10)
			if q.a != nil {
				e.Subject = q.a.subject
			}
			if e.Purpose == "login" {
				e.Subject = "id:" + e.Subject
			}
		}
	}
	q.events = append(q.events, e)
}
func (s *Server) publish(ctx context.Context, e Event) error {
	if s.cfg.Hooks.OnEvent != nil {
		s.cfg.Hooks.OnEvent(ctx, e)
	}
	if s.registry != nil {
		return event.Dispatch(ctx, e)
	}
	return nil
}
func (s *Server) dispatchAuth(ctx context.Context, e any) {
	if s.registry != nil {
		if err := event.Dispatch(ctx, e); err != nil {
			slog.ErrorContext(ctx, "Laravel authentication listener failed")
		}
	}
}

func (q *request) flush(ctx context.Context) {
	for _, e := range q.frameworkEvents {
		q.dispatchAuth(ctx, e)
	}
	for _, e := range q.events {
		if e.Kind == RefreshTokenReused && q.cfg.OnReuse != nil {
			q.cfg.OnReuse(e.FamilyID)
		}
		if err := q.publishCommitted(ctx, e); err != nil {
			slog.ErrorContext(ctx, "Lukk event listener failed", "kind", e.Kind)
		}
	}
}

// A fork alert is advisory. Reporting a failure to the client after
// commit would cause another grace rotation. Never log the panic value.
func (s *Server) publishCommitted(ctx context.Context, e Event) (err error) {
	if e.Kind == RefreshFamilyForked {
		defer func() {
			if recover() != nil {
				err = errors.New("refresh fork listener panicked")
			}
		}()
	}
	return s.publish(ctx, e)
}

// AtDispatch lets a listener veto erasure while the account is still
// locked. Laravel defers ordinary listeners until after commit.
func (e Event) AtDispatch() bool { return e.Kind == AccountDeleting }
