package lukk

import (
	"cmp"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/web"
)

type passkeyUser struct {
	*account
	credentials webauthn.Credentials
	stored      map[string][]byte
}

func (u passkeyUser) WebAuthnID() []byte                         { return []byte(u.handle) }
func (u passkeyUser) WebAuthnName() string                       { return cmp.Or(u.email, u.subject) }
func (u passkeyUser) WebAuthnDisplayName() string                { return cmp.Or(u.email, u.subject) }
func (u passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

func (u passkeyUser) hasVerifiedKey() bool {
	for _, c := range u.credentials {
		if c.Flags.UserVerified {
			return true
		}
	}
	return false
}
func (q *request) sealCredential(c *webauthn.Credential, id string) ([]byte, error) {
	raw, err := json.Marshal(c)
	if err != nil || len(c.PublicKey) == 0 || q.box == nil {
		return nil, errors.New("cannot seal passkey credential")
	}
	return q.box.Seal(nil, nil, raw, []byte(q.a.handle+":"+id)), nil
}

func (q *request) credentials() (passkeyUser, error) {
	u := passkeyUser{account: q.a, stored: make(map[string][]byte)}
	keys, err := q.cfg.Passkeys.AllForUser(q.tx.ctx, q.a.id)
	if err != nil {
		return u, err
	}

	for _, key := range keys {
		if key.UserID != q.a.id {
			return u, errors.New("passkey repository returned another account")
		}
		id := key.ID
		if q.box == nil {
			return u, errors.New("credential encryption key unavailable")
		}
		raw, err := q.box.Open(nil, nil, key.Credential, []byte(q.a.handle+":"+id))
		// An unreadable key cannot authenticate, but must not prevent use
		// of another valid credential or turn an assertion into a server error.
		var c webauthn.Credential
		if err != nil || json.Unmarshal(raw, &c) != nil || base64.RawURLEncoding.EncodeToString(c.ID) != id {
			continue
		}
		u.stored[id] = key.Credential
		u.credentials = append(u.credentials, c)
	}
	return u, nil
}

// Include every stored ID in browser options, even if a key cannot currently
// be decrypted. Assertion validation still requires a readable, owned key.
func (q *request) passkeyDescriptors(u passkeyUser) ([]protocol.CredentialDescriptor, error) {
	ids, err := q.cfg.Passkeys.CredentialIDsFor(q.tx.ctx, q.a.id)
	if err != nil {
		return nil, err
	}
	descriptors := u.credentials.CredentialDescriptors()
	for _, id := range ids {
		if _, ok := u.stored[id]; ok {
			continue
		}
		if raw, err := base64.RawURLEncoding.Strict().DecodeString(id); err == nil && len(raw) > 0 {
			descriptors = append(descriptors, protocol.CredentialDescriptor{Type: protocol.PublicKeyCredentialType, CredentialID: raw})
		}
	}
	return descriptors, nil
}

// PHP emits a fresh 16-byte challenge (22 unpadded base64url characters).
// Supply it before go-webauthn builds its session so the verifier and the
// client always receive the same bytes.
func passkeyChallenge() []byte {
	challenge := make([]byte, 16)
	rand.Read(challenge)
	return challenge
}

func registrationChallenge(options *protocol.PublicKeyCredentialCreationOptions) error {
	options.Challenge = passkeyChallenge()
	return nil
}

func (q *request) beginRegistration() (*PasskeyCreationOptions, error) {
	u, err := q.credentials()
	if err != nil {
		return nil, err
	}
	excluded, err := q.passkeyDescriptors(u)
	if err != nil {
		return nil, err
	}
	opts, session, err := q.wa.BeginRegistration(u, registrationChallenge, webauthn.WithExclusions(excluded),
		webauthn.WithCredentialParameters([]protocol.CredentialParameter{
			{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
			{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgRS256},
		}))
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(session)
	if err != nil {
		return nil, err
	}
	err = q.storeRegistration(data)
	if q.cfg.PasskeyTTL <= 0 {
		// go-webauthn substitutes its own default for a zero duration.
		opts.Response.Timeout = 0
	}
	return &PasskeyCreationOptions{opts.Response, append([]protocol.CredentialDescriptor{}, opts.Response.CredentialExcludeList...)}, err
}

func badPasskey() *AuthError {
	return validationError(fieldErrors{"credential": "The passkey could not be verified."})
}

// lukk-core forwards client capability hints even when no extension was
// requested. Discard these unsigned hints, including any PRF output, before
// validation. Leave signed authenticator data and all other checks intact.
func (q *request) credentialJSON() ([]byte, error) {
	credential, _ := q.body["credential"].(map[string]any)
	hints, _ := credential["clientExtensionResults"].(map[string]any)
	credential = maps.Clone(credential)
	// Browser transport hints are outside the signed attestation. Discard
	// malformed entries before decoding the library's string-only field.
	if response, ok := credential["response"].(object); ok && response["transports"] != nil {
		response = maps.Clone(response)
		response["transports"] = transportHints(response["transports"])
		credential["response"] = response
	}
	if hints != nil {
		hints = maps.Clone(hints)
		credential["clientExtensionResults"] = hints
	}
	delete(hints, "credProps")
	delete(hints, "prf")
	return json.Marshal(credential)
}

// Exactly one parameter is non-NULL for a session, and SQL equality
// never matches two NULLs. A familyless token still has a binding.
const registrationOwner = "kind='registration' AND user_id=? AND (family=? OR external_binding=?)"

func (q *request) storeRegistration(data []byte) error {
	// Registration has no ceremony_id on the wire. The family owns the
	// outstanding registration, so another session cannot complete it.
	local, binding := q.challengeBinding(q.claims)
	if _, err := q.tx.Exec("DELETE FROM lukk_challenges WHERE "+registrationOwner, q.a.id, local, binding); err != nil {
		return err
	}
	_, err := putChallenge(q.tx, "registration", &q.a.id, q.claims, q.now, q.passkeyLifetime(), data)
	return err
}

// The caller holds the account lock throughout selection and consumption.
func (q *request) pullRegistration() (challenge, error) {
	var ch challenge
	local, binding := q.challengeBinding(q.claims)
	err := q.tx.locked("SELECT payload,expires FROM lukk_challenges WHERE "+registrationOwner+" AND expires>?", q.a.id, local, binding, q.now).Scan(&ch.payload, &ch.expires)
	if err == nil {
		err = q.tx.deleteOne("DELETE FROM lukk_challenges WHERE "+registrationOwner, q.a.id, local, binding)
	}
	return ch, err
}

func (q *request) finishRegistration() (*AuthError, error) {
	if fields := q.validateCredential(true); len(fields) > 0 {
		return ValidationError(fields), nil
	}
	bad := validationError(fieldErrors{"credential": "The passkey could not be registered."})
	ch, err := q.pullRegistration()
	if errors.Is(err, sql.ErrNoRows) {
		return bad, nil
	}
	if err != nil {
		return nil, err
	}
	var session webauthn.SessionData
	if err = json.Unmarshal(ch.payload, &session); err != nil {
		return nil, err
	}
	raw, err := q.credentialJSON()
	if err != nil {
		return nil, err
	}
	response, err := protocol.ParseCredentialCreationResponseBytes(raw)
	if err != nil {
		return bad, nil
	}
	u, err := q.credentials()
	if err != nil {
		return nil, err
	}
	c, err := q.wa.CreateCredential(u, session, response)
	// Read the clock again after the challenge lock, credential lookup and
	// ceremony. Browser timeouts do not enforce our server-side deadline.
	if err != nil || c == nil || ch.expires <= q.Server.now().Unix() || q.cfg.UserVerification == "required" && !c.Flags.UserVerified {
		return bad, nil
	}
	id := base64.RawURLEncoding.EncodeToString(c.ID)
	if id == "" || len(id) > 255 {
		return bad, nil
	}
	key := passkeyRecord(c, id)
	encrypted, err := q.sealCredential(c, id)
	if err != nil {
		return nil, err
	}
	name := q.field("name")
	key.UserID, key.Created, key.Credential = q.a.id, new(q.now), encrypted
	if name != "" {
		key.Name = &name
	}
	stored, err := q.cfg.Passkeys.Store(q.tx.ctx, key)
	if err != nil {
		return nil, err
	}
	if !stored {
		return bad, nil
	}
	q.record(Event{Kind: PasskeyRegistered, CredentialID: id, Name: name})
	return nil, err
}

// PHP keeps a challenge for another 30 seconds so an assertion submitted
// just before the browser closes its prompt can still reach the server.
func (q *request) passkeyLifetime() int64 {
	return max(0, q.cfg.PasskeyTTL+30)
}

func (q *request) beginPasskeyLogin() (*PasskeyRequestOptions, error) {
	options, session, err := q.wa.BeginDiscoverableLogin(webauthn.WithChallenge(passkeyChallenge()))
	if err != nil {
		return nil, err
	}
	return q.assertionOptions("passkey", options, session)
}
func (q *request) beginPasskeyConfirmation() (*PasskeyRequestOptions, error) {
	u, err := q.credentials()
	if err != nil {
		return nil, err
	}
	allowed, err := q.passkeyDescriptors(u)
	if err != nil {
		return nil, err
	}
	uv := protocol.VerificationPreferred
	if u.requiresVerification(q.cfg.Users) {
		uv = protocol.VerificationRequired
	}
	options := []webauthn.LoginOption{
		webauthn.WithChallenge(passkeyChallenge()),
		webauthn.WithUserVerification(uv),
		webauthn.WithAllowedCredentials(allowed),
	}
	var opts *protocol.CredentialAssertion
	var session *webauthn.SessionData
	if len(u.credentials) == 0 {
		// Still issue family-bound options. No unreadable key can complete them.
		opts, session, err = q.wa.BeginDiscoverableLogin(options...)
	} else {
		opts, session, err = q.wa.BeginLogin(u, options...)
	}
	if err != nil {
		return nil, err
	}
	return q.assertionOptions("step-up", opts, session)
}

func (q *request) assertionOptions(kind string, options *protocol.CredentialAssertion, session *webauthn.SessionData) (*PasskeyRequestOptions, error) {
	data, err := json.Marshal(session)
	if err != nil {
		return nil, err
	}
	var uid *int64

	if q.claims != nil {
		uid = &q.a.id

	}
	token, err := putChallenge(q.tx, kind, uid, q.claims, q.now, q.passkeyLifetime(), data)
	if q.cfg.PasskeyTTL <= 0 {
		options.Response.Timeout = 0
	}
	return &PasskeyRequestOptions{CeremonyID: token, Options: PasskeyAssertionOptions{options.Response, append([]protocol.CredentialDescriptor{}, options.Response.AllowedCredentials...)}}, err
}

func (q *request) assertion(kind string) (assertionResult, *AuthError, error) {
	var zero assertionResult
	if fields := q.validateCredential(false); len(fields) > 0 {
		return zero, ValidationError(fields), nil
	}
	ch, err := getChallenge(q.tx, kind, q.field("ceremony_id"), q.now, true)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, badPasskey(), nil
	}
	if err != nil {
		return zero, nil, err
	}
	var session webauthn.SessionData
	if err = json.Unmarshal(ch.payload, &session); err != nil {
		return zero, nil, err
	}
	raw, err := q.credentialJSON()
	if err != nil {
		return zero, nil, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(raw)
	if err != nil {
		return zero, badPasskey(), nil
	}
	id := base64.RawURLEncoding.EncodeToString(parsed.RawID)
	if kind == "step-up" {
		if !ch.matches(q.Server, q.a.id, q.claims) || len(session.AllowedCredentialIDs) == 0 {
			return zero, badPasskey(), nil
		}
	} else {
		key, err := q.cfg.Passkeys.FindByCredentialID(q.tx.ctx, id)
		if errors.Is(err, sql.ErrNoRows) {
			return zero, badPasskey(), nil
		}
		if err != nil {
			return zero, nil, err
		}
		if key.ID != id {
			return zero, badPasskey(), nil
		}
		q.a, err = byID(q.tx, key.UserID)
		if errors.Is(err, sql.ErrNoRows) {
			return zero, badPasskey(), nil
		}
		if err != nil {
			return zero, nil, err
		}
	}
	if kind == "passkey" && q.a.handle != string(parsed.Response.UserHandle) {
		return zero, badPasskey(), nil
	}
	u, err := q.credentials()
	if err != nil {
		return zero, nil, err
	}
	previous, owned := u.stored[id]
	if !owned {
		return zero, badPasskey(), nil
	}
	var c *webauthn.Credential
	if kind == "step-up" {
		c, err = q.wa.ValidateLogin(u, session, parsed)
	} else {
		c, err = q.wa.ValidateDiscoverableLogin(func([]byte, []byte) (webauthn.User, error) { return u, nil }, session, parsed)
	}
	// Discoverable login acquires the account lock after pulling the
	// challenge. Both login and step-up can also wait on credential I/O.
	if err != nil || c == nil || ch.expires <= q.Server.now().Unix() || base64.RawURLEncoding.EncodeToString(c.ID) != id {
		return zero, badPasskey(), nil
	}
	if c.Authenticator.CloneWarning {
		q.record(Event{Kind: PasskeyCloneDetected, CredentialID: id})
		return zero, badPasskey(), nil
	}
	// Required UV checks this assertion. Only an enrollment that already
	// established UV can count as multiple factors or authorize strong step-up.
	userVerified := parsed.Response.AuthenticatorData.Flags.UserVerified()
	verified := c.Flags.UserVerified && userVerified
	if kind == "step-up" && u.requiresVerification(q.cfg.Users) && !verified || kind == "passkey" && q.cfg.UserVerification == "required" && !userVerified {
		return zero, badPasskey(), nil
	}
	if q.cfg.BlockUnverified && q.verifiesEmail() && !q.a.verified {
		return zero, unverifiedError(), nil
	}
	encrypted, err := q.sealCredential(c, id)
	if err != nil {
		return zero, nil, err
	}
	updated, err := q.cfg.Passkeys.UpdateCredential(q.tx.ctx, q.a.id, id, previous, encrypted, q.now)
	if err != nil {
		return zero, nil, err
	}
	if !updated {
		return zero, badPasskey(), nil
	}
	if !verified && kind == "passkey" {
		result, refusal, err := q.firstFactor(passkeyMethods(false))
		return assertionResult{login: result}, refusal, err
	}
	if err = q.release("confirm"); err != nil {
		return zero, nil, err
	}
	if kind == "step-up" {
		proof, err := q.confirmationToken()
		return assertionResult{proof: proof}, nil, err
	}
	pair, err := q.start(passkeyMethods(true), nil)
	return assertionResult{login: LoginResult{Pair: &pair}}, nil, err
}

func listPasskeys(q *request) (*web.Response, error) {
	keys, err := q.passkeySummaries()
	if err != nil {
		return nil, err
	}
	return web.JSON(object{"passkeys": keys}), nil
}

func (q *request) storedSummaries() ([]models.Passkey, error) {
	stored, err := q.cfg.Passkeys.SummariesForUser(q.tx.ctx, q.a.id)
	if err != nil {
		return nil, err
	}
	for _, key := range stored {
		if key.UserID != q.a.id {
			return nil, errors.New("passkey repository returned another account")
		}
	}
	return stored, nil
}

func (q *request) passkeySummaries() ([]PasskeySummary, error) {
	stored, err := q.storedSummaries()
	if err != nil {
		return nil, err
	}
	keys := make([]PasskeySummary, 0, len(stored))
	for _, key := range stored {
		keys = append(keys, PasskeySummary{ID: key.ID, Name: key.Name, LastUsedAt: key.LastUsed})
	}
	return keys, nil
}

func removePasskey(q *request) (*web.Response, error) {
	return web.NoContent(), q.deletePasskey(q.r.PathValue("credentialId"))
}

func (q *request) deletePasskey(id string) error {
	// Match the stored spelling even on case-insensitive SQL collations.
	ids, err := q.cfg.Passkeys.CredentialIDsFor(q.tx.ctx, q.a.id)
	if err != nil {
		return err
	}
	if !slices.Contains(ids, id) {
		return nil
	}
	if err = q.removeCredential(id); errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	return q.revokeFamilies(q.localFamily())
}

func (q *request) removeCredential(id string) error {
	removed, err := q.cfg.Passkeys.Delete(q.tx.ctx, q.a.id, id)
	if err != nil {
		return err
	}
	if !removed {
		return sql.ErrNoRows
	}
	q.record(Event{Kind: PasskeyDeleted, CredentialID: id})
	return nil
}
func (q *request) removeAllPasskeys() error {
	keys, err := q.storedSummaries()
	if err != nil {
		return err
	}
	for _, key := range keys {
		if err = q.removeCredential(key.ID); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	return nil
}

const maxTransportHints = 8

var transportToken = regexp.MustCompile("^[a-z][a-z0-9-]{0,31}$")

func transportHints(value any) []string {
	var hints []string
	add := func(v any) {
		if s, ok := v.(string); ok && len(hints) < maxTransportHints && transportToken.MatchString(s) && !slices.Contains(hints, s) {
			hints = append(hints, s)
		}
	}
	switch v := value.(type) {
	case []any:
		for _, s := range v {
			add(s)
		}
	case []string:
		for _, s := range v {
			add(s)
		}
	case []protocol.AuthenticatorTransport:
		for _, s := range v {
			add(string(s))
		}
	case object:
		for _, key := range slices.Sorted(maps.Keys(v)) {
			add(v[key])
		}
	}
	return hints
}

// Transport hints are unsigned. Bound them before storing either the public
// metadata or the encrypted credential, including for a custom ceremony.
func passkeyRecord(c *webauthn.Credential, id string) models.Passkey {
	key := models.Passkey{ID: id, Transports: models.PasskeyTransports{}}
	if guid := c.Authenticator.AAGUID; len(guid) == 16 {
		formatted := fmt.Sprintf("%x-%x-%x-%x-%x", guid[:4], guid[4:6], guid[6:8], guid[8:10], guid[10:])
		key.AAGUID = &formatted
	}
	key.Transports = append(key.Transports, transportHints(c.Transport)...)
	c.Transport = make([]protocol.AuthenticatorTransport, len(key.Transports))
	for i, hint := range key.Transports {
		c.Transport[i] = protocol.AuthenticatorTransport(hint)
	}
	return key
}
