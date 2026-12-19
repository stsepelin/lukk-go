//go:build integration

package lukk

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stsepelin/lukk-go/models"
)

// This test authenticator signs real localhost challenges. No private key
// leaves the test, and registration and login use the normal WebAuthn parser.
type testAuthenticator struct {
	key         *ecdsa.PrivateKey
	id, handle  []byte
	counter     uint32
	verified    bool
	crossOrigin bool
}

func keyConfig(c *Config) {
	c.RPID = "localhost"
	c.Origins = []string{"https://localhost"}
	c.UserVerification = "preferred"
	c.EncryptionKey = []byte(secret()[:32])
	c.RateMultiplier = 10
}
func newAuthenticator(t *testing.T, f *fixture) *testAuthenticator {
	t.Helper()
	var handle string
	if err := f.row(t.Context(), "SELECT handle FROM lukk_users WHERE id=1").Scan(&handle); err != nil {
		t.Fatal(err)
	}
	return authenticatorFor(t, []byte(handle), "test-credential")
}
func authenticatorFor(t *testing.T, handle []byte, id string) *testAuthenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &testAuthenticator{key: key, handle: handle, id: []byte(id), verified: true}
}
func (a *testAuthenticator) wire(t *testing.T, challenge []byte, create bool) object {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	kind := "webauthn.get"
	flags := byte(1)
	if a.verified {
		flags |= 4
	}
	if create {
		kind = "webauthn.create"
		flags |= 0x40
	}
	client, err := json.Marshal(object{"type": kind, "challenge": enc(challenge), "origin": "https://localhost", "crossOrigin": a.crossOrigin})
	if err != nil {
		t.Fatal(err)
	}
	response := object{"clientDataJSON": enc(client)}
	rp := sha256.Sum256([]byte("localhost"))
	data := binary.BigEndian.AppendUint32(append(rp[:], flags), a.counter)
	if create {
		pub := a.key.PublicKey
		cose, err := webauthncbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pub.X.FillBytes(make([]byte, 32)), -3: pub.Y.FillBytes(make([]byte, 32))})
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, make([]byte, 16)...)
		data = binary.BigEndian.AppendUint16(data, uint16(len(a.id)))
		data = append(append(data, a.id...), cose...)
		att, err := webauthncbor.Marshal(object{"fmt": "none", "attStmt": object{}, "authData": data})
		if err != nil {
			t.Fatal(err)
		}
		response["attestationObject"] = enc(att)
		response["transports"] = []string{"usb", "internal"}
	} else {
		response["userHandle"] = enc(a.handle)
		response["authenticatorData"] = enc(data)
		sum := sha256.Sum256(client)
		signed := sha256.Sum256(append(data, sum[:]...))
		sig, err := ecdsa.SignASN1(rand.Reader, a.key, signed[:])
		if err != nil {
			t.Fatal(err)
		}
		response["signature"] = enc(sig)
	}
	return object{"type": "public-key", "id": enc(a.id), "rawId": enc(a.id), "response": response}
}
func (a *testAuthenticator) enroll(t *testing.T, f *fixture, access, proof string) error {
	t.Helper()
	options, err := f.StartPasskeyRegistration(t.Context(), access, proof)
	if err != nil {
		return err
	}
	return f.FinishPasskeyRegistration(t.Context(), access, proof, "desk", a.wire(t, options.Challenge, true))
}
func (a *testAuthenticator) assertion(t *testing.T, f *fixture, access string) PasskeyAssertion {
	t.Helper()
	var opts *PasskeyRequestOptions
	var err error
	if access == "" {
		opts, err = f.StartPasskeyLogin(t.Context(), "client")
	} else {
		opts, err = f.StartPasskeyConfirmation(t.Context(), "client", access)
	}
	if err != nil {
		t.Fatal(err)
	}
	return PasskeyAssertion{CeremonyID: opts.CeremonyID, Credential: a.wire(t, opts.Options.Challenge, false)}
}
func keyAccount(t *testing.T, f *fixture) (*testAuthenticator, string, string) {
	t.Helper()
	access, _ := f.register(t)
	proof, err := f.ConfirmPassword(t.Context(), "client", access, "password")
	if err != nil {
		t.Fatal(err)
	}
	return newAuthenticator(t, f), access, proof
}
func TestPasskeySignedCeremonies(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	var events []EventKind
	f := setup(t, func(c *Config) {
		keyConfig(c)
		c.Hooks.OnEvent = func(_ context.Context, e Event) { events = append(events, e.Kind) }
	})
	key, access, proof := keyAccount(t, f)
	opts, err := f.StartPasskeyRegistration(ctx, access, proof)
	if err != nil {
		t.Fatal(err)
	}
	create := object{"credential": key.wire(t, opts.Challenge, true), "name": "desk"}
	f.call(t, 204, "POST", "/auth/passkeys", create, access, proof)
	f.call(t, 422, "POST", "/auth/passkeys", create, access, proof)
	opts, err = f.StartPasskeyRegistration(ctx, access, proof)
	if err != nil || len(opts.Excluded) != 1 {
		t.Fatal("missing exclusion", err)
	}
	requireRefusal(t, key.enroll(t, f, access, proof), 422, "credential")
	_, err = f.ConfirmPassword(ctx, "client", access, "password")
	requireRefusal(t, err, 422, "password")
	key.counter = 1
	login := key.assertion(t, f, "")
	body := object{"credential": login.Credential, "ceremony_id": login.CeremonyID}
	result := f.call(t, 200, "POST", "/auth/passkeys/login", body, "", "")
	f.call(t, 422, "POST", "/auth/passkeys/login", body, "", "")
	token := result["access_token"].(string)
	key.counter++
	step := key.assertion(t, f, token)
	f.call(t, 200, "POST", "/auth/confirm-passkey", object{"credential": step.Credential, "ceremony_id": step.CeremonyID}, token, "")
	// Reusing a nonzero signature counter is a clone warning.
	_, err = f.FinishPasskeyLogin(ctx, "client", key.assertion(t, f, ""))
	requireRefusal(t, err, 422, "credential")
	if len(events) == 0 || events[len(events)-1] != PasskeyCloneDetected {
		t.Fatal("missing clone warning", events)
	}
	key.counter++
	signed, err := f.FinishPasskeyConfirmation(ctx, "client", token, key.assertion(t, f, token))
	if err != nil || signed == "" {
		t.Fatal("step-up", err)
	}
	id := base64.RawURLEncoding.EncodeToString(key.id)
	if err = f.DeletePasskey(ctx, token, signed, id); err != nil {
		t.Fatal(err)
	}
	f.call(t, 401, "GET", "/user", nil, access, "")
	f.call(t, 200, "GET", "/user", nil, token, "")
	_, err = f.FinishPasskeyLogin(ctx, "client", key.assertion(t, f, ""))
	requireRefusal(t, err, 422, "credential")
}

type failingCeremony struct {
	WebAuthnCeremony
	invalidTime bool
}

func (c failingCeremony) begin() (*webauthn.SessionData, error) {
	if c.invalidTime {
		return &webauthn.SessionData{Expires: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}, nil
	}
	return nil, errors.New("authenticator unavailable")
}
func (c failingCeremony) BeginRegistration(webauthn.User, ...webauthn.RegistrationOption) (*protocol.CredentialCreation, *webauthn.SessionData, error) {
	s, err := c.begin()
	return &protocol.CredentialCreation{}, s, err
}
func (c failingCeremony) BeginDiscoverableLogin(...webauthn.LoginOption) (*protocol.CredentialAssertion, *webauthn.SessionData, error) {
	s, err := c.begin()
	return &protocol.CredentialAssertion{}, s, err
}
func (c failingCeremony) BeginLogin(webauthn.User, ...webauthn.LoginOption) (*protocol.CredentialAssertion, *webauthn.SessionData, error) {
	return c.BeginDiscoverableLogin()
}

type foreignPasskeys struct{ DatabasePasskeys }

func (foreignPasskeys) AllForUser(context.Context, int64) ([]models.Passkey, error) {
	return []models.Passkey{{UserID: 2}}, nil
}
func (foreignPasskeys) SummariesForUser(ctx context.Context, id int64) ([]models.Passkey, error) {
	return foreignPasskeys{}.AllForUser(ctx, id)
}

func TestPasskeyFailureBoundaries(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t, keyConfig)
	key, access, proof := keyAccount(t, f)
	original := f.wa
	for _, tc := range []struct {
		name    string
		badTime bool
	}{{"unavailable", false}, {"invalid-expiration", true}} {
		t.Run(tc.name, func(t *testing.T) {
			f.wa = failingCeremony{invalidTime: tc.badTime}
			if _, err := f.StartPasskeyLogin(ctx, "client"); err == nil {
				t.Fatal("issued login challenge")
			}
			if _, err := f.StartPasskeyRegistration(ctx, access, proof); err == nil {
				t.Fatal("issued registration challenge")
			}
			if _, err := f.StartPasskeyConfirmation(ctx, "client", access); err == nil {
				t.Fatal("issued confirmation challenge")
			}
		})
	}
	f.wa = original
	empty := key.assertion(t, f, access)
	_, err := f.FinishPasskeyConfirmation(ctx, "client", access, empty)
	requireRefusal(t, err, 422, "credential")
	if err = key.enroll(t, f, access, proof); err != nil {
		t.Fatal(err)
	}
	f.wa = failingCeremony{}
	if _, err = f.StartPasskeyConfirmation(ctx, "client", access); err == nil {
		t.Fatal("ignored begin login failure")
	}
	f.wa = original
	f.cfg.Passkeys = foreignPasskeys{}
	if _, err = f.ListPasskeys(ctx, access); err == nil {
		t.Fatal("foreign summary disclosed")
	}
	if _, err = f.ConfirmPassword(ctx, "client", access, "password"); err == nil {
		t.Fatal("foreign credential used")
	}
	f.cfg.Passkeys = DatabasePasskeys{}
	box := f.box
	f.box = nil
	if _, err = f.StartPasskeyRegistration(ctx, access, proof); err == nil {
		t.Fatal("loaded credential without encryption key")
	}
	f.box = box
	if _, err = f.db.ExecContext(ctx, "UPDATE lukk_credentials SET credential=?", []byte("corrupt")); err != nil {
		t.Fatal(err)
	}
	opts, err := f.StartPasskeyRegistration(ctx, access, proof)
	if err != nil || len(opts.Excluded) != 1 {
		t.Fatal("unreadable credential lost its exclusion", err)
	}
	_, err = f.FinishPasskeyLogin(ctx, "client", key.assertion(t, f, ""))
	requireRefusal(t, err, 422, "credential")
	if err = f.cfg.Passkeys.PruneOrphaned(f.db.Context(ctx)); err != nil {
		t.Fatal(err)
	}
}

type alteredCredentials struct {
	DatabasePasskeys
	change string
}

func (s alteredCredentials) FindByCredentialID(ctx context.Context, id string) (models.Passkey, error) {
	k, err := s.DatabasePasskeys.FindByCredentialID(ctx, id)
	if s.change == "id" {
		k.ID = "other"
	}
	if s.change == "owner" {
		k.UserID = 999
	}
	return k, err
}
func (s alteredCredentials) UpdateCredential(context.Context, int64, string, []byte, []byte, int64) (bool, error) {
	return false, nil
}
func (s alteredCredentials) Delete(context.Context, int64, string) (bool, error) { return false, nil }

func TestPasskeyRejectsChangedCredential(t *testing.T) {
	t.Parallel()
	f := setup(t, keyConfig)
	key, access, proof := keyAccount(t, f)
	if err := key.enroll(t, f, access, proof); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	for _, change := range []string{"id", "owner", "concurrent-update", "wrong-handle", "signature", "unverified-email", "missing-uv"} {
		t.Run(change, func(t *testing.T) {
			c := f.cfg
			defer func() { f.cfg = c }()
			attempt := key.assertion(t, f, "")
			response := attempt.Credential["response"].(object)
			status := 422
			switch change {
			case "signature":
				response["signature"] = "AA"
			case "wrong-handle":
				response["userHandle"] = "AA"
			case "unverified-email":
				f.cfg.BlockUnverified = true
				status = 403
			case "missing-uv":
				key.verified = false
				defer func() { key.verified = true }()
				f.cfg.UserVerification = "required"
				attempt = key.assertion(t, f, "")
			default:
				f.cfg.Passkeys = alteredCredentials{change: change}
			}
			result, err := f.FinishPasskeyLogin(ctx, "client", attempt)
			requireRefusal(t, err, status, "")
			if result.Pair != nil {
				t.Fatal("issued a token after refusal")
			}
		})
	}
	f.cfg.Passkeys = alteredCredentials{}
	if err := f.DeletePasskey(ctx, access, proof, base64.RawURLEncoding.EncodeToString(key.id)); err != nil {
		t.Fatal("concurrent delete should be idempotent", err)
	}
}

func TestPasskeyChallengePayloads(t *testing.T) {
	t.Parallel()
	f := setup(t, keyConfig)
	key, access, proof := keyAccount(t, f)
	ctx := t.Context()
	for _, mode := range []string{"invalid JSON", "invalid stored session"} {
		t.Run(mode, func(t *testing.T) {
			if _, err := f.StartPasskeyRegistration(ctx, access, proof); err != nil {
				t.Fatal(err)
			}
			login := key.assertion(t, f, "")
			credential := object{"id": "test"}
			if mode == "invalid JSON" {
				credential["extra"] = make(chan int)
			} else {
				if _, err := f.db.ExecContext(ctx, "UPDATE lukk_challenges SET payload=? WHERE kind IN ('registration','passkey')", []byte("{")); err != nil {
					t.Fatal(err)
				}
			}
			login.Credential = credential
			for _, err := range []error{f.FinishPasskeyRegistration(ctx, access, proof, "name", credential), func() error { _, err := f.FinishPasskeyLogin(ctx, "client", login); return err }()} {
				var refused *AuthError
				if err == nil || errors.As(err, &refused) {
					t.Fatal("expected codec error", err)
				}
			}
		})
	}
	opts, err := f.StartPasskeyRegistration(ctx, access, proof)
	if err != nil {
		t.Fatal(err)
	}
	requireRefusal(t, f.FinishPasskeyRegistration(ctx, access, proof, "", key.wire(t, []byte("wrong challenge"), true)), 422, "credential")
	if len(opts.Challenge) == 0 {
		t.Fatal("empty registration challenge")
	}
	key.id = make([]byte, 192)
	requireRefusal(t, key.enroll(t, f, access, proof), 422, "credential")
}

func TestPasskeySingleFactorLogin(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { keyConfig(c); c.TwoFactor = true })
	key, access, proof := keyAccount(t, f)
	key.verified = false
	if err := key.enroll(t, f, access, proof); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	// Even a fresh UV assertion cannot upgrade an unverified enrollment.
	key.verified = true
	_, err := f.FinishPasskeyConfirmation(ctx, "client", access, key.assertion(t, f, access))
	requireRefusal(t, err, 422, "credential")
	key.verified = false
	factor, err := f.EnableTwoFactor(ctx, "1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.ExecContext(ctx, "UPDATE lukk_users SET confirmed=? WHERE id=1", f.nowAt.Unix()); err != nil {
		t.Fatal(err)
	}
	result, err := f.FinishPasskeyLogin(ctx, "client", key.assertion(t, f, ""))
	if err != nil || result.Pair != nil || result.ChallengeToken == "" {
		t.Fatal("missing second factor", err)
	}
	pair, err := f.CompleteChallenge(ctx, "client", Challenge{Token: result.ChallengeToken, RecoveryCode: factor.RecoveryCodes[0]})
	if err != nil {
		t.Fatal(err)
	}
	methods := f.verify(pair.AccessToken).AMR
	if len(methods) != 3 || methods[0] != "pop" || methods[1] != "user" || methods[2] != "otp" {
		t.Fatal("incorrect assurance", methods)
	}
}

func TestPasskeyFeatureAndLimit(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	ctx := t.Context()
	_, err := f.StartPasskeyLogin(ctx, "client")
	_, finish := f.FinishPasskeyLogin(ctx, "client", PasskeyAssertion{})
	_, start := f.StartPasskeyConfirmation(ctx, "client", "")
	_, end := f.FinishPasskeyConfirmation(ctx, "client", "", PasskeyAssertion{})
	_, reg := f.StartPasskeyRegistration(ctx, "", "")
	_, list := f.ListPasskeys(ctx, "")
	for _, failure := range []error{err, finish, start, end, reg, list} {
		if failure == nil || failure.Error() != "passkeys are disabled" {
			t.Fatal("disabled feature", failure)
		}
	}
	f = setup(t, func(c *Config) {
		keyConfig(c)
		c.RateMultiplier = 1
		c.Limits = map[string]RateLimit{"passkeys": {Attempts: 1}}
	})
	access, _ := f.register(t)
	if _, err = f.StartPasskeyLogin(ctx, "client"); err != nil {
		t.Fatal(err)
	}
	_, err = f.StartPasskeyConfirmation(ctx, "client", access)
	requireRefusal(t, err, 429, "")
}

// An extension can return a credential without the public key required
// for the next authentication. Never commit that credential.
type incompleteCeremony struct{ WebAuthnCeremony }

func (c incompleteCeremony) CreateCredential(u webauthn.User, s webauthn.SessionData, r *protocol.ParsedCredentialCreationData) (*webauthn.Credential, error) {
	k, err := c.WebAuthnCeremony.CreateCredential(u, s, r)
	if k != nil {
		k.PublicKey = nil
	}
	return k, err
}
func (c incompleteCeremony) ValidateLogin(u webauthn.User, s webauthn.SessionData, r *protocol.ParsedCredentialAssertionData) (*webauthn.Credential, error) {
	k, err := c.WebAuthnCeremony.ValidateLogin(u, s, r)
	if k != nil {
		k.PublicKey = nil
	}
	return k, err
}
func TestIncompletePasskeyIsNeverStored(t *testing.T) {
	f := setup(t, keyConfig)
	key, access, proof := keyAccount(t, f)
	original := f.wa
	f.wa = incompleteCeremony{original}
	if err := key.enroll(t, f, access, proof); err == nil || !strings.Contains(err.Error(), "cannot seal") {
		t.Fatal(err)
	}
	f.wa = original
	if err := key.enroll(t, f, access, proof); err != nil {
		t.Fatal(err)
	}
	f.wa = incompleteCeremony{original}
	if _, err := f.FinishPasskeyConfirmation(t.Context(), "client", access, key.assertion(t, f, access)); err == nil || !strings.Contains(err.Error(), "cannot seal") {
		t.Fatal(err)
	}
	f.wa = original
	if _, err := f.FinishPasskeyConfirmation(t.Context(), "client", access, key.assertion(t, f, access)); err != nil {
		t.Fatal(err)
	}
}

func TestPasskeyCrossOriginFrame(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t, keyConfig)
	key, access, proof := keyAccount(t, f)
	key.crossOrigin = true
	requireRefusal(t, key.enroll(t, f, access, proof), 422, "credential")
	key.crossOrigin = false
	if err := key.enroll(t, f, access, proof); err != nil {
		t.Fatal(err)
	}
	key.crossOrigin = true
	_, err := f.FinishPasskeyLogin(ctx, "client", key.assertion(t, f, ""))
	requireRefusal(t, err, 422, "credential")
	_, err = f.FinishPasskeyConfirmation(ctx, "client", access, key.assertion(t, f, access))
	requireRefusal(t, err, 422, "credential")
	key.crossOrigin = false
	if _, err = f.FinishPasskeyLogin(ctx, "client", key.assertion(t, f, "")); err != nil {
		t.Fatal(err)
	}
}

func TestPasskeyConfirmationHandle(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t, keyConfig)
	key, access, proof := keyAccount(t, f)
	if err := key.enroll(t, f, access, proof); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"foreign", "absent", "matching"} {
		assertion := key.assertion(t, f, access)
		response := assertion.Credential["response"].(object)
		switch mode {
		case "foreign":
			response["userHandle"] = base64.RawURLEncoding.EncodeToString([]byte("different-owner"))
		case "absent":
			delete(response, "userHandle")
		}
		proof, err := f.FinishPasskeyConfirmation(ctx, "client", access, assertion)
		if mode == "foreign" {
			requireRefusal(t, err, 422, "credential")
			if proof != "" {
				t.Fatal("foreign handle yielded a proof")
			}
		} else if err != nil || proof == "" {
			t.Fatal(mode, err)
		}
	}
}

type unverifiedRegistration struct{ WebAuthnCeremony }

func (c unverifiedRegistration) CreateCredential(u webauthn.User, s webauthn.SessionData, r *protocol.ParsedCredentialCreationData) (*webauthn.Credential, error) {
	k, err := c.WebAuthnCeremony.CreateCredential(u, s, r)
	if k != nil {
		k.Flags.UserVerified = false
	}
	return k, err
}

func TestRegistrationEnforcesUserVerificationAfterCeremony(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { keyConfig(c); c.UserVerification = "required" })
	key, access, proof := keyAccount(t, f)
	original := f.wa
	f.wa = unverifiedRegistration{original}
	requireRefusal(t, key.enroll(t, f, access, proof), 422, "credential")
	f.wa = original
	if err := key.enroll(t, f, access, proof); err != nil {
		t.Fatal(err)
	}
}

type emptyCeremonyResult struct{ WebAuthnCeremony }

func (emptyCeremonyResult) CreateCredential(webauthn.User, webauthn.SessionData, *protocol.ParsedCredentialCreationData) (*webauthn.Credential, error) {
	return nil, nil
}
func (emptyCeremonyResult) ValidateLogin(webauthn.User, webauthn.SessionData, *protocol.ParsedCredentialAssertionData) (*webauthn.Credential, error) {
	return nil, nil
}

func TestPasskeyCeremonyResultChecks(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t, keyConfig)
	key, access, proof := keyAccount(t, f)
	original := f.wa
	f.wa = emptyCeremonyResult{original}
	requireRefusal(t, key.enroll(t, f, access, proof), 422, "credential")
	f.wa = original
	key.id = make([]byte, 191) // Exactly 255 unpadded base64url characters.
	opts, err := f.StartPasskeyRegistration(ctx, access, proof)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.FinishPasskeyRegistration(ctx, access, proof, "", key.wire(t, opts.Challenge, true)); err != nil {
		t.Fatal(err)
	}
	saved, err := f.cfg.Passkeys.AllForUser(f.db.Context(ctx), 1)
	if err != nil || len(saved) != 1 || saved[0].Name != nil {
		t.Fatal("unnamed credential was not stored as NULL", err)
	}
	f.wa = emptyCeremonyResult{original}
	_, err = f.FinishPasskeyConfirmation(ctx, "client", access, key.assertion(t, f, access))
	requireRefusal(t, err, 422, "credential")
}

type unexpectedAssertion struct {
	WebAuthnCeremony
	t *testing.T
}

func (c unexpectedAssertion) ValidateLogin(webauthn.User, webauthn.SessionData, *protocol.ParsedCredentialAssertionData) (*webauthn.Credential, error) {
	c.t.Error("disallowed assertion reached the ceremony")
	return nil, nil
}

func TestPasskeyStepUpRequiresOriginalAllowList(t *testing.T) {
	t.Parallel()
	f := setup(t, keyConfig)
	key, access, proof := keyAccount(t, f)
	pending := key.assertion(t, f, access)
	if err := key.enroll(t, f, access, proof); err != nil {
		t.Fatal(err)
	}
	f.wa = unexpectedAssertion{f.wa, t}
	_, err := f.FinishPasskeyConfirmation(t.Context(), "client", access, pending)
	requireRefusal(t, err, 422, "credential")
}

type invalidCredentialStore struct {
	DatabasePasskeys
	rows []models.Passkey
}

func (s invalidCredentialStore) AllForUser(context.Context, int64) ([]models.Passkey, error) {
	return s.rows, nil
}
func (s invalidCredentialStore) CredentialIDsFor(context.Context, int64) ([]string, error) {
	return []string{"", "!", "AQ"}, nil
}

func TestUnreadableCredentialDescriptors(t *testing.T) {
	t.Parallel()
	f := setup(t, keyConfig)
	tx, err := f.begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	q := request{Server: f.Server, a: &account{id: 1, handle: "account"}, tx: tx}
	// A JSON decoder may populate the ID before returning an error.
	sealed := q.box.Seal(nil, nil, []byte(`{"ID":"AQ==","publicKey":42}`), []byte("account:AQ"))
	mismatch := q.box.Seal(nil, nil, []byte(`{"id":"Aw=="}`), []byte("account:Ag"))
	q.cfg.Passkeys = invalidCredentialStore{rows: []models.Passkey{{ID: "AQ", Credential: sealed, UserID: 1}, {ID: "Ag", Credential: mismatch, UserID: 1}}}
	u, err := q.credentials()
	if err != nil || len(u.credentials) != 0 {
		t.Fatal("invalid credential loaded", err)
	}
	descriptors, err := q.passkeyDescriptors(u)
	if err != nil || len(descriptors) != 1 || string(descriptors[0].CredentialID) != "\x01" {
		t.Fatal(descriptors, err)
	}
	for _, response := range []object{{}, {"transports": []any{"usb", 1}}} {
		q.body = object{"credential": object{"response": response}}
		raw, err := q.credentialJSON()
		if err != nil {
			t.Fatal(err)
		}
		var result struct{ Response object }
		if err = json.Unmarshal(raw, &result); err != nil {
			t.Fatal(err)
		}
		_, sent := response["transports"]
		_, included := result.Response["transports"]
		if sent != included {
			t.Fatal(string(raw))
		}
	}
}
