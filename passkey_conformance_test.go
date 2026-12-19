//go:build integration && conformance

package lukk

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"

	"go.laravel.com/crypt"
)

// Keep one instance of lukk-core's software authenticator alive through all
// three ceremonies. Exercise the exported actions without any HTTP adapter.
func softwareKey(t *testing.T, ctx context.Context) func(string, any) map[string]any {
	t.Helper()
	const script = `
 import { createInterface } from 'node:readline'
 import { createAuthenticator } from './conformance/authenticator.ts'
 import { credentialToJSON } from './src/webauthn.ts'
 const authenticator = createAuthenticator()
 for await (const line of createInterface({input: process.stdin})) {
   const {method, options} = JSON.parse(line)
   console.log(JSON.stringify(credentialToJSON(authenticator[method](options))))
 }
 `
	cmd := exec.CommandContext(ctx, "node", "--input-type=module", "-e", script)
	cmd.Dir = "../lukk-js/packages/core"
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stdin.Close()
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
	})
	send, receive := json.NewEncoder(stdin), json.NewDecoder(stdout)
	return func(method string, options any) map[string]any {
		t.Helper()
		if err := send.Encode(object{"method": method, "options": options}); err != nil {
			t.Fatal(err)
		}
		var result object
		if err := receive.Decode(&result); err != nil {
			t.Fatal(err)
		}
		return result
	}
}
func TestPasskeyActionConformance(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	credential := softwareKey(t, ctx)
	f := setup(t, func(c *Config) { c.RPID = "localhost"; c.Origins = []string{"http://localhost:8000"} })
	registered, err := f.Register(ctx, "caller", Registration{Name: "User", Email: "user@example.com", Password: "password", PasswordConfirmation: "password"})
	if err != nil {
		t.Fatal(err)
	}
	access := registered.Pair.AccessToken
	proof, err := f.ConfirmPassword(ctx, "caller", access, "password")
	if err != nil {
		t.Fatal(err)
	}
	creation, err := f.StartPasskeyRegistration(ctx, access, proof)
	if err != nil {
		t.Fatal(err)
	}
	if len(creation.Parameters) != 2 || creation.Parameters[0].Algorithm != -7 || creation.Parameters[1].Algorithm != -257 {
		t.Fatal("unexpected passkey algorithms", creation.Parameters)
	}
	attestation := credential("create", creation)
	attestation["response"].(object)["transports"] = []any{"usb", 42, "nfc", "usb", "UPPER", "internal", "bad hint", object{"x": true}, "smart-card"}
	if err = f.FinishPasskeyRegistration(ctx, access, proof, "key", attestation); err != nil {
		t.Fatal(err)
	}
	login, err := f.StartPasskeyLogin(ctx, "caller")
	if err != nil {
		t.Fatal(err)
	}
	assertion := PasskeyAssertion{CeremonyID: login.CeremonyID, Credential: credential("get", login.Options)}
	signedIn, err := f.FinishPasskeyLogin(ctx, "caller", assertion)
	if err != nil || signedIn.Pair == nil {
		t.Fatal("login", err)
	}
	_, err = f.FinishPasskeyLogin(ctx, "caller", assertion)
	requireRefusal(t, err, 422, "credential")
	other := signedIn.Pair.AccessToken
	step, err := f.StartPasskeyConfirmation(ctx, "caller", other)
	if err != nil {
		t.Fatal(err)
	}
	proof, err = f.FinishPasskeyConfirmation(ctx, "caller", other, PasskeyAssertion{CeremonyID: step.CeremonyID, Credential: credential("get", step.Options)})
	if err != nil || proof == "" {
		t.Fatal("confirmation", err)
	}
	f.call(t, 423, "GET", "/auth/account/export", nil, access, proof)
	exported := f.call(t, 200, "GET", "/auth/account/export", nil, other, proof)
	summary := exported["passkeys"].([]any)[0].(object)
	if summary["aaguid"] != "00000000-0000-0000-0000-000000000000" || !slices.Equal(summary["transports"].([]any), []any{"usb", "nfc", "internal", "smart-card"}) || len(summary) != 6 {
		t.Fatal("unexpected passkey metadata", summary)
	}
	// A lost key cannot authorize login or prevent a metadata-only export.
	rotated := f.cfg
	rotated.EncryptionKey = []byte(secret()[:32])
	server, err := NewWithDatabase(f.db, rotated)
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := server.StartPasskeyLogin(ctx, "caller")
	if err != nil {
		t.Fatal(err)
	}
	_, err = server.FinishPasskeyLogin(ctx, "caller", PasskeyAssertion{CeremonyID: attempt.CeremonyID, Credential: credential("get", attempt.Options)})
	requireRefusal(t, err, 422, "credential")
	if data, err := server.ExportAccount(ctx, "1"); err != nil || len(data["passkeys"].([]object)) != 1 {
		t.Fatal("unreadable credential blocked export", err)
	}
	keys, err := f.ListPasskeys(ctx, other)
	if err != nil || len(keys) != 1 || keys[0].Name == nil || *keys[0].Name != "key" || keys[0].LastUsedAt == nil {
		t.Fatal("registered key", err)
	}
	requireRefusal(t, f.DeletePasskey(ctx, access, proof, keys[0].ID), 423, "")
	if err = f.DeletePasskey(ctx, other, proof, "missing"); err != nil {
		t.Fatal(err)
	}
	f.call(t, 200, "GET", "/user", nil, access, "")
	for range 2 {
		if err = f.DeletePasskey(ctx, other, proof, keys[0].ID); err != nil {
			t.Fatal(err)
		}
	}
	f.call(t, 401, "GET", "/user", nil, access, "")
	if keys, err = f.ListPasskeys(ctx, other); err != nil || len(keys) != 0 {
		t.Fatal("deleted key", err)
	}
}

func TestPHPCredentialConformance(t *testing.T) {
	if _, err := os.Stat("../lukk/vendor/autoload.php"); os.IsNotExist(err) {
		t.Skip("requires the PHP package with its Composer dependencies")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	credential := softwareKey(t, ctx)
	challenge, key := secret(), secret()[:32]
	creation := credential("create", object{"challenge": challenge, "user": object{"id": base64.RawURLEncoding.EncodeToString([]byte("42"))}})
	in, err := json.Marshal(object{"challenge": challenge, "credential": creation, "testKey": key})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "php", "-d", "display_errors=stderr", "-d", "error_reporting=8191", "testdata/php-credentials.php")
	cmd.Stdin = bytes.NewReader(in)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct{ ID, Record, Seed, Password, Recovery string }
	if err = json.Unmarshal(out, &fixture); err != nil {
		t.Fatal(err)
	}
	source, err := crypt.New(key, crypt.AES256CBC)
	if err != nil {
		t.Fatal(err)
	}
	configureImport := func(c *Config) {
		importConfig(c)
		c.RPID = "localhost"
		c.Origins = []string{"http://localhost:8000"}
	}
	f := setup(t, configureImport)
	now := f.nowAt.Unix()
	row := PHPPasskey{ID: fixture.ID, EncryptedPublicKey: fixture.Record, Created: now}
	u := PHPUser{Subject: "42", Email: "php@example.com", PasswordHash: fixture.Password, EncryptedTOTP: fixture.Seed, Confirmed: &now, RecoveryHashes: []string{fixture.Recovery}, Passkeys: []PHPPasskey{row}}
	snapshot := PHPSnapshot{Guard: "api", RPID: "other.example", Users: []PHPUser{u}}
	if err = f.ImportPHP(ctx, snapshot, source); err == nil {
		t.Fatal("accepted foreign relying party")
	}
	snapshot.RPID = "localhost"
	snapshot.Users[0].Subject = "43"
	if err = f.ImportPHP(ctx, snapshot, source); err == nil {
		t.Fatal("accepted foreign user handle")
	}
	snapshot.Users[0].Subject = "42"
	if err = f.ImportPHP(ctx, snapshot, source); err != nil {
		t.Fatal(err)
	}
	login, err := f.StartPasskeyLogin(ctx, "caller")
	if err != nil {
		t.Fatal(err)
	}
	result, err := f.FinishPasskeyLogin(ctx, "caller", PasskeyAssertion{CeremonyID: login.CeremonyID, Credential: credential("get", login.Options)})
	if err != nil || result.Pair == nil {
		t.Fatal("PHP passkey login", err)
	}
	claims, err := f.Verify(ctx, result.Pair.AccessToken)
	if err != nil || claims == nil || claims.Subject != "42" {
		t.Fatal("PHP identity", err)
	}
	password, err := f.Attempt(ctx, "caller", u.Email, "password")
	if err != nil || password.ChallengeToken == "" {
		t.Fatal("PHP bcrypt verification", err)
	}
	if _, err = f.CompleteChallenge(ctx, "caller", Challenge{Token: password.ChallengeToken, RecoveryCode: "recovery"}); err != nil {
		t.Fatal("PHP recovery", err)
	}
	// A legacy credential with no prior UV initialization can prove presence.
	// Even with a UV assertion today it still needs the enrolled second factor.
	raw, err := source.DecryptString(row.EncryptedPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	var record object
	if err = json.Unmarshal([]byte(raw), &record); err != nil {
		t.Fatal(err)
	}
	record["uvInitialized"] = false
	updated, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	snapshot.Users[0].Passkeys[0].EncryptedPublicKey = source.EncryptString(string(updated))
	legacy := setup(t, configureImport)
	if err = legacy.ImportPHP(ctx, snapshot, source); err != nil {
		t.Fatal(err)
	}
	options, err := legacy.StartPasskeyLogin(ctx, "caller")
	if err != nil {
		t.Fatal(err)
	}
	pending, err := legacy.FinishPasskeyLogin(ctx, "caller", PasskeyAssertion{CeremonyID: options.CeremonyID, Credential: credential("get", options.Options)})
	if err != nil || pending.ChallengeToken == "" || pending.Pair != nil {
		t.Fatal("uninitialized UV did not require a second factor", err)
	}
	completed, err := legacy.CompleteChallenge(ctx, "caller", Challenge{Token: pending.ChallengeToken, RecoveryCode: "recovery"})
	if err != nil {
		t.Fatal(err)
	}
	weak, err := legacy.Verify(ctx, completed.AccessToken)
	if err != nil || weak == nil || !slices.Equal(weak.AMR, []string{"pop", "user", "otp"}) {
		t.Fatal("possession-only login misrepresented", err)
	}

	for _, tc := range []struct {
		name  string
		count uint32
	}{
		{"passwordless", 0}, {"counter regression", 17},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := setup(t, configureImport)
			key := row
			key.SignCount = tc.count
			data := PHPSnapshot{Guard: "api", RPID: "localhost", Users: []PHPUser{{Subject: "42", Passkeys: []PHPPasskey{key}}}}
			if err := target.ImportPHP(ctx, data, source); err != nil {
				t.Fatal(err)
			}
			options, err := target.StartPasskeyLogin(ctx, "caller")
			if err != nil {
				t.Fatal(err)
			}
			result, err := target.FinishPasskeyLogin(ctx, "caller", PasskeyAssertion{CeremonyID: options.CeremonyID, Credential: credential("get", options.Options)})
			if tc.count > 0 {
				requireRefusal(t, err, 422, "credential")
			} else if err != nil || result.Pair == nil {
				t.Fatal("passwordless import", err)
			}
		})
	}
}

func TestExternalPasskeyConformance(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	credential := softwareKey(t, ctx)
	f := setup(t, func(c *Config) { c.RPID = "localhost"; c.Origins = []string{"http://localhost:8000"} })
	local, _ := f.register(t)
	without := coIssued(t, f.Server, "1", "familyless", nil)
	named := coIssued(t, f.Server, "1", "named", 42)
	proof, err := f.ConfirmPassword(ctx, "caller", without, "password")
	if err != nil {
		t.Fatal(err)
	}
	creation, err := f.StartPasskeyRegistration(ctx, without, proof)
	if err != nil {
		t.Fatal(err)
	}
	attestation := credential("create", creation)
	otherProof, err := f.ConfirmPassword(ctx, "caller", named, "password")
	if err != nil {
		t.Fatal(err)
	}
	// A different family with a valid proof cannot consume the registration.
	requireRefusal(t, f.FinishPasskeyRegistration(ctx, named, otherProof, "foreign", attestation), 422, "credential")
	if err := f.FinishPasskeyRegistration(ctx, without, proof, "key", attestation); err != nil {
		t.Fatal(err)
	}
	assert := func() PasskeyAssertion {
		step, err := f.StartPasskeyConfirmation(ctx, "caller", named)
		if err != nil {
			t.Fatal(err)
		}
		return PasskeyAssertion{CeremonyID: step.CeremonyID, Credential: credential("get", step.Options)}
	}
	_, err = f.FinishPasskeyConfirmation(ctx, "caller", without, assert())
	requireRefusal(t, err, 422, "credential")
	current := coIssued(t, f.Server, "1", "next", "42")
	confirmed, err := f.FinishPasskeyConfirmation(ctx, "caller", current, assert())
	if err != nil || confirmed == "" {
		t.Fatal("failed to confirm external family", err)
	}
	f.call(t, 200, "GET", "/auth/account/export", nil, named, confirmed)
	for _, token := range []string{without, local} {
		f.call(t, 423, "GET", "/auth/account/export", nil, token, confirmed)
	}
}
