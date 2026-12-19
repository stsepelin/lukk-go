//go:build integration

package lukk

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/auth"
	"go.laravel.com/db"
)

func TestPasskeyPasswordAssurance(t *testing.T) {
	t.Parallel()
	for _, stored := range []string{"", "!", "*", "imported-not-a-hash", "$P$BlegacyPhpassHashValue0123456", "$2y$10$truncated", "$6$rounds=5000$salt$x", "$2b$12$tooshort", "!!", "*0"} {
		for _, provider := range []UserProvider{DatabaseUsers{}, &SubjectUsers{}, memberUsers(), LaravelUsers{Provider: &auth.ModelUsers[models.User]{}}} {
			if usablePasskeyPassword(provider, []byte(stored)) {
				t.Errorf("%T counted placeholder %q", provider, stored)
			}
		}
	}
	for _, stored := range []string{
		"$2y$10$" + strings.Repeat("x", 53), "$argon2id$v=19$m=65536,t=4,p=1$c2FsdHNhbHQ$YWJjZA", "$argon2i$v=19$m=65536,t=4,p=1$c2FsdHNhbHQ$YWJjZA",
		"$2b$13$tooshort", "$6$rounds=5001$salt$x", "_J9..salt", "$2b$31$x", "$5$rounds=" + strings.Repeat("9", 32) + "$salt$x",
		"abJnggxhB/yWI", "$1$salt$" + strings.Repeat("x", 22), "$5$rounds=5000$salt$" + strings.Repeat("x", 43), "$6$salt$" + strings.Repeat("x", 86),
	} {
		if !usablePasskeyPassword(DatabaseUsers{}, []byte(stored)) {
			t.Errorf("unrecognized password format %q", stored)
		}
	}
	type opaqueProvider struct{ DatabaseUsers }
	for _, provider := range []UserProvider{nil, opaqueProvider{}, LaravelUsers{}} {
		if !usablePasskeyPassword(provider, []byte("!")) || usablePasskeyPassword(provider, []byte{}) || usablePasskeyPassword(provider, nil) {
			t.Errorf("ambiguous password handling under %T", provider)
		}
	}
}

func TestPasskeyAccountAssurance(t *testing.T) {
	t.Parallel()
	f := setup(t, keyConfig)
	single, access, proof := keyAccount(t, f)
	single.verified = false
	ctx := f.db.Context(t.Context())
	expect := func(level protocol.UserVerificationRequirement, n int) {
		t.Helper()
		opts, err := f.StartPasskeyConfirmation(ctx, "client", access)
		if err != nil {
			t.Fatal(err)
		}
		if got := opts.Options.UserVerification; got != level || len(opts.Options.Allowed) != n {
			t.Fatalf("expected %s with %d credentials, got %s with %d", level, n, got, len(opts.Options.Allowed))
		}
	}
	expect(protocol.VerificationRequired, 0)
	if err := single.enroll(t, f, access, proof); err != nil {
		t.Fatal(err)
	}
	expect(protocol.VerificationRequired, 1)
	attempt := func(key *testAuthenticator) error {
		t.Helper()
		token, err := f.FinishPasskeyConfirmation(ctx, "client", access, key.assertion(t, f, access))
		if err == nil && token == "" {
			t.Fatal("successful step-up returned no proof")
		}
		return err
	}
	requireRefusal(t, attempt(single), 422, "credential")
	password := func(value string) {
		t.Helper()
		if _, err := db.Exec(ctx, "UPDATE lukk_users SET password=? WHERE id=1", []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	password("!")
	expect(protocol.VerificationPreferred, 1)
	if err := attempt(single); err != nil {
		t.Fatal("stranded passwordless account", err)
	}
	// The strength requirement can increase while the browser is prompting.
	pending := single.assertion(t, f, access)
	password("$2b$13$tooshort")
	_, err := f.FinishPasskeyConfirmation(ctx, "client", access, pending)
	requireRefusal(t, err, 422, "credential")
	password("")
	multi := authenticatorFor(t, single.handle, "verified")
	if err := multi.enroll(t, f, access, proof); err != nil {
		t.Fatal(err)
	}
	expect(protocol.VerificationRequired, 2)
	requireRefusal(t, attempt(single), 422, "credential")
	if err := attempt(multi); err != nil {
		t.Fatal("refused multi-factor key", err)
	}
}

type indexedPasskeys struct{ DatabasePasskeys }

func (indexedPasskeys) CredentialIDsFor(context.Context, int64) ([]string, error) {
	ids := map[int]string{3: "one", 7: "two"}
	return []string{base64.RawURLEncoding.EncodeToString([]byte(ids[3])), base64.RawURLEncoding.EncodeToString([]byte(ids[7]))}, nil
}

func TestPasskeyConfirmationIDs(t *testing.T) {
	t.Parallel()
	f := setup(t, keyConfig)
	key, access, _ := keyAccount(t, f)
	ctx := f.db.Context(t.Context())
	if _, err := db.Exec(ctx, "INSERT INTO lukk_users(id,handle,password) VALUES(2,?,?)", secret(), []byte("unused")); err != nil {
		t.Fatal(err)
	}
	for i, id := range []string{"mine", "theirs"} {
		if ok, err := f.cfg.Passkeys.Store(ctx, models.Passkey{ID: base64.RawURLEncoding.EncodeToString([]byte(id)), UserID: int64(i + 1), Credential: []byte("unreadable")}); err != nil || !ok {
			t.Fatal("store", err)
		}
	}
	opts, err := f.StartPasskeyConfirmation(ctx, "client", access)
	if err != nil || len(opts.Options.Allowed) != 1 || string(opts.Options.Allowed[0].CredentialID) != "mine" {
		t.Fatal("incorrect account credential list", err)
	}
	key.id = []byte("mine")
	_, err = f.FinishPasskeyConfirmation(ctx, "client", access, key.assertion(t, f, access))
	requireRefusal(t, err, 422, "credential")
	f.cfg.Passkeys = indexedPasskeys{}
	opts, err = f.StartPasskeyConfirmation(ctx, "client", access)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(opts.Options)
	if err != nil {
		t.Fatal(err)
	}
	var response struct {
		IDs []protocol.CredentialDescriptor `json:"allowCredentials"`
	}
	if err := json.Unmarshal(raw, &response); err != nil || len(response.IDs) != 2 || string(response.IDs[0].CredentialID) != "one" || string(response.IDs[1].CredentialID) != "two" {
		t.Fatal("expected ordered JSON list", err)
	}
}
