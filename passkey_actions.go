package lukk

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/go-webauthn/webauthn/protocol"
	"go.laravel.com/web"
)

// PasskeyCreationOptions keeps excludeCredentials present even for a first key.
type PasskeyCreationOptions struct {
	protocol.PublicKeyCredentialCreationOptions
	Excluded []protocol.CredentialDescriptor `json:"excludeCredentials"`
}

// PasskeyAssertionOptions keeps allowCredentials present for discoverable login.
type PasskeyAssertionOptions struct {
	protocol.PublicKeyCredentialRequestOptions
	Allowed []protocol.CredentialDescriptor `json:"allowCredentials"`
}

// The protocol uses json v1's omitempty to omit a zero timeout. The
// framework's json v2 would otherwise send an immediate timeout instead.
func (o PasskeyCreationOptions) MarshalJSON() ([]byte, error) {
	type wire PasskeyCreationOptions
	o.Timeout = max(0, o.Timeout)
	return json.Marshal(wire(o))
}

func (o PasskeyAssertionOptions) MarshalJSON() ([]byte, error) {
	type wire PasskeyAssertionOptions
	o.Timeout = max(0, o.Timeout)
	return json.Marshal(wire(o))
}

// PasskeyRequestOptions pairs a single-use ceremony ID with browser options.
type PasskeyRequestOptions struct {
	CeremonyID string                  `json:"ceremony_id"`
	Options    PasskeyAssertionOptions `json:"options"`
}

// PasskeyAssertion carries the browser's untrusted credential response.
type PasskeyAssertion struct {
	CeremonyID string         `json:"ceremony_id"`
	Credential map[string]any `json:"credential"`
}

type assertionResult struct {
	login LoginResult
	proof string
}

func (s *Server) requirePasskeys() error {
	if s.extra || s.wa == nil {
		return errors.New("passkeys are disabled")
	}
	return nil
}

// StartPasskeyRegistration replaces this session's pending registration.
func (s *Server) StartPasskeyRegistration(ctx context.Context, access, proof string) (*PasskeyCreationOptions, error) {
	q, err := s.bearerAction(ctx, "", access, nil)
	if err != nil {
		return nil, err
	}
	var result *PasskeyCreationOptions
	err = q.withConfirmedPasskeySession(ctx, proof, func() (*AuthError, error) {
		var err error
		result, err = q.beginRegistration()
		return nil, err
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// FinishPasskeyRegistration checks the confirmation proof again and binds
// the new credential to the account that started the ceremony.
func (s *Server) FinishPasskeyRegistration(ctx context.Context, access, proof, name string, credential map[string]any) error {
	q, err := s.bearerAction(ctx, "", access, object{"name": name, "credential": credential})
	if err != nil {
		return err
	}
	return q.withConfirmedPasskeySession(ctx, proof, q.finishRegistration)
}

func (q *request) withConfirmedPasskeySession(ctx context.Context, proof string, run func() (*AuthError, error)) error {
	if err := q.requirePasskeys(); err != nil {
		return err
	}
	return q.withSession(ctx, signed, func() (*AuthError, error) {
		if refusal, err := q.checkProof(q.a.id, proof); refusal != nil || err != nil {
			return refusal, err
		}
		return run()
	})
}

// StartPasskeyLogin begins a discoverable login without a user identifier.
func (s *Server) StartPasskeyLogin(ctx context.Context, caller string) (*PasskeyRequestOptions, error) {
	if err := s.requirePasskeys(); err != nil {
		return nil, err
	}
	q := request{Server: s, caller: callerAddress(caller, s.cfg.IPv6Prefix)}
	if err := q.consume(ctx, "passkeys:"+q.ip(), 30); err != nil {
		return nil, err
	}
	var result *PasskeyRequestOptions
	err := q.withTransaction(ctx, func() error {
		var err error
		result, err = q.beginPasskeyLogin()
		return err
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// FinishPasskeyLogin may return a pending second factor for a possession-only key.
func (s *Server) FinishPasskeyLogin(ctx context.Context, caller string, in PasskeyAssertion) (LoginResult, error) {
	if err := s.requirePasskeys(); err != nil {
		return LoginResult{}, err
	}
	q := request{Server: s, caller: callerAddress(caller, s.cfg.IPv6Prefix), body: object{"credential": in.Credential, "ceremony_id": in.CeremonyID}}
	if err := q.consume(ctx, "passkeys:"+q.ip(), 30); err != nil {
		return LoginResult{}, err
	}
	return q.completeLogin(ctx, func() (LoginResult, *AuthError, error) {
		result, refusal, err := q.assertion("passkey")
		return result.login, refusal, err
	})
}

// StartPasskeyConfirmation begins a step-up bound to the current family.
func (s *Server) StartPasskeyConfirmation(ctx context.Context, caller, access string) (*PasskeyRequestOptions, error) {
	if err := s.requirePasskeys(); err != nil {
		return nil, err
	}
	q, err := s.bearerAction(ctx, caller, access, nil)
	if err != nil {
		return nil, err
	}
	var result *PasskeyRequestOptions
	err = q.withSession(ctx, AbilityAccount, func() (*AuthError, error) {
		key := "passkeys:" + q.ip()
		until, err := q.reserveLimit(q.tx, key, 30, 1)
		if err != nil {
			return nil, err
		}
		if until != 0 {
			return q.rateError(key, until), nil
		}
		result, err = q.beginPasskeyConfirmation()
		return nil, err
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// FinishPasskeyConfirmation issues a session-bound proof after verification.
func (s *Server) FinishPasskeyConfirmation(ctx context.Context, caller, access string, in PasskeyAssertion) (string, error) {
	if err := s.requirePasskeys(); err != nil {
		return "", err
	}
	q, err := s.bearerAction(ctx, caller, access, object{"credential": in.Credential, "ceremony_id": in.CeremonyID})
	if err != nil {
		return "", err
	}
	var result assertionResult
	err = q.withSession(ctx, AbilityAccount, func() (*AuthError, error) {
		if refusal, err := q.userLimit("confirm", 5); refusal != nil || err != nil {
			return refusal, err
		}
		var refusal *AuthError
		var err error
		result, refusal, err = q.assertion("step-up")
		return refusal, err
	})
	if err != nil {
		return "", err
	}
	return result.proof, nil
}

func registrationOptions(q *request) (*web.Response, error) {
	options, err := q.beginRegistration()
	return web.JSON(options), err
}

func registerPasskey(q *request) (*web.Response, error) {
	refusal, err := q.finishRegistration()
	if refusal != nil {
		return refusal.response(), err
	}
	return web.NoContent(), err
}

func loginOptions(q *request) (*web.Response, error) {
	options, err := q.beginPasskeyLogin()
	return web.JSON(options), err
}

func confirmOptions(q *request) (*web.Response, error) {
	options, err := q.beginPasskeyConfirmation()
	return web.JSON(options), err
}

func passkeyLogin(q *request) (*web.Response, error) {
	result, refusal, err := q.assertion("passkey")
	if refusal != nil {
		return refusal.response(), err
	}
	return q.loginResponse(result.login, err)
}

func confirmPasskey(q *request) (*web.Response, error) {
	result, refusal, err := q.assertion("step-up")
	if refusal != nil {
		return refusal.response(), err
	}
	return web.JSON(object{"confirmation_token": result.proof}), err
}

// PasskeySummary exposes only the metadata returned by the passkey index.
type PasskeySummary struct {
	ID         string  `json:"id"`
	Name       *string `json:"name"`
	LastUsedAt *int64  `json:"last_used_at"`
}

// ListPasskeys returns the current account's credentials without their key material.
func (s *Server) ListPasskeys(ctx context.Context, access string) ([]PasskeySummary, error) {
	if err := s.requirePasskeys(); err != nil {
		return nil, err
	}
	q, err := s.bearerAction(ctx, "", access, nil)
	if err != nil {
		return nil, err
	}
	var keys []PasskeySummary
	err = q.withSession(ctx, AbilityAccount, func() (*AuthError, error) {
		var err error
		keys, err = q.passkeySummaries()
		return nil, err
	})
	if err != nil {
		return nil, err
	}
	return keys, nil
}

// DeletePasskey requires a confirmation for this session. Removing a key
// revokes the account's other sessions. Missing keys are a no-op.
func (s *Server) DeletePasskey(ctx context.Context, access, proof, id string) error {
	q, err := s.bearerAction(ctx, "", access, nil)
	if err != nil {
		return err
	}
	return q.withConfirmedPasskeySession(ctx, proof, func() (*AuthError, error) { return nil, q.deletePasskey(id) })
}
