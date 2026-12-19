//go:build integration

package lukk

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"go.laravel.com/web"
)

func TestPasskeyActions(t *testing.T) {
	f := setup(t, func(c *Config) {
		c.RPID = "localhost"
		c.Origins = []string{"https://localhost"}
	})
	ctx := t.Context()
	token, _ := f.register(t)
	keys, err := f.ListPasskeys(ctx, token)
	if err != nil || keys == nil || len(keys) != 0 {
		t.Fatal("first list", err)
	}
	_, err = f.ListPasskeys(ctx, "bad")
	requireRefusal(t, err, 401, "")
	proof, err := f.ConfirmPassword(ctx, "client", token, "password")
	if err != nil {
		t.Fatal(err)
	}
	other, err := f.StartSession(ctx, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.StartPasskeyRegistration(ctx, token, "")
	requireRefusal(t, err, 423, "")
	_, err = f.StartPasskeyRegistration(ctx, other.AccessToken, proof)
	if requireRefusal(t, err, 423, "").Reason != "confirmation_session_mismatch" {
		t.Fatal("cross-session proof")
	}
	creation, err := f.StartPasskeyRegistration(ctx, token, proof)
	if err != nil {
		t.Fatal(err)
	}
	assertOptionList := func(options any, field string) {
		t.Helper()
		wire, err := json.Marshal(options)
		if err != nil || !strings.Contains(string(wire), `"`+field+`":[]`) {
			t.Fatalf("missing empty %s list: %v", field, err)
		}
	}
	assertOptionList(creation, "excludeCredentials")
	hints := object{"credProps": object{"rk": true}, "prf": object{}}
	malformed := object{"id": "invalid", "clientExtensionResults": hints}
	requireRefusal(t, f.FinishPasskeyRegistration(ctx, token, proof, "test", malformed), 422, "credential")
	if len(hints) != 2 {
		t.Fatal("mutated caller-owned credential")
	}
	login, err := f.StartPasskeyLogin(ctx, "client")
	if err != nil {
		t.Fatal(err)
	}
	assertOptionList(login, "allowCredentials")
	step, err := f.StartPasskeyConfirmation(ctx, "client", token)
	if err != nil {
		t.Fatal(err)
	}
	if login.CeremonyID == step.CeremonyID || !ceremonyID.MatchString(login.CeremonyID) || !ceremonyID.MatchString(step.CeremonyID) {
		t.Fatal("invalid ceremony IDs")
	}
	attempt := PasskeyAssertion{CeremonyID: login.CeremonyID, Credential: malformed}
	_, err = f.FinishPasskeyLogin(ctx, "client", attempt)
	requireRefusal(t, err, 422, "credential")
	attempt.CeremonyID = step.CeremonyID
	_, err = f.FinishPasskeyConfirmation(ctx, "client", token, attempt)
	requireRefusal(t, err, 422, "credential")
	var remaining int
	if err = f.row(ctx, "SELECT count(*) FROM lukk_challenges WHERE kind IN ('registration','passkey','step-up')").Scan(&remaining); err != nil || remaining != 0 {
		t.Fatal("failed ceremonies were not consumed", err)
	}
}

func TestPasskeyActionLimits(t *testing.T) {
	f := setup(t, func(c *Config) {
		c.RPID = "localhost"
		c.Origins = []string{"https://localhost"}
		c.Limits = map[string]RateLimit{"passkeys": {Attempts: 1, DecaySeconds: 40}}
		c.Hooks.RateLimitKeyUsing = func(*web.Request) string { return "client" }
	})
	f.call(t, 200, "POST", "/auth/passkeys/login-options", nil, "", "")
	_, err := f.StartPasskeyLogin(t.Context(), "client")
	requireRefusal(t, err, 429, "")
}

func TestPasskeyMetadata(t *testing.T) {
	u := passkeyUser{account: &account{subject: "public-id", username: "local-login"}}
	for _, name := range []string{"public-id", "user@example.test"} {
		if u.WebAuthnName() != name || u.WebAuthnDisplayName() != name {
			t.Fatal("unexpected credential display name")
		}
		u.email = "user@example.test"
	}
	if got := transportHints(object{"a": "usb", "b": "ble", "c": []any{"nested"}, "d": "usb"}); !slices.Equal(got, []string{"usb", "ble"}) {
		t.Fatal(got)
	}
	long := strings.Repeat("a", 32)
	c := &webauthn.Credential{Transport: []protocol.AuthenticatorTransport{"USB", "usb", "usb", "nfc", "9", "a\n", protocol.AuthenticatorTransport(long + "b"), protocol.AuthenticatorTransport(long), "one", "two", "three", "four", "smart-card", "excess"}}
	c.Authenticator.AAGUID = []byte("0123456789abcdef")
	key := passkeyRecord(c, "credential-id")
	if key.AAGUID == nil || *key.AAGUID != "30313233-3435-3637-3839-616263646566" || !slices.Equal(key.Transports, []string{"usb", "nfc", long, "one", "two", "three", "four", "smart-card"}) {
		t.Fatal("wrong passkey metadata", key.Transports)
	}
	if !slices.EqualFunc(key.Transports, c.Transport, func(a string, b protocol.AuthenticatorTransport) bool { return a == string(b) }) {
		t.Fatal("sealed hints differ from public metadata")
	}
}
