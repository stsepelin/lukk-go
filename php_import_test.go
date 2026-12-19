//go:build integration

package lukk

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/pquerna/otp/totp"
	"go.laravel.com/crypt"
	"go.laravel.com/hash"
	"go.laravel.com/str"
)

func phpSource(t *testing.T) *crypt.Encrypter {
	t.Helper()
	source, err := crypt.New(crypt.GenerateKey(crypt.AES256CBC), crypt.AES256CBC)
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func phpHash(t *testing.T, value string) string {
	t.Helper()
	h, err := (hash.Hasher{Rounds: 4}).Make(value)
	if err != nil {
		t.Fatal(err)
	}
	return "$2y$" + h[4:]
}

func importConfig(c *Config) {
	c.Users = SubjectUsers{Generate: str.UUID}
	c.TwoFactor = true
	c.Abilities = true
	c.LoginTimebox = time.Millisecond
}

func TestPHPImport(t *testing.T) {
	t.Parallel()
	checkPHPImport(t, setup(t, importConfig))
}

func checkPHPImport(t *testing.T, f *fixture) {
	t.Helper()
	ctx := t.Context()
	source := phpSource(t)
	const seed = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	now := f.nowAt.Unix()
	user := PHPUser{Subject: "9039", Name: "Imported", Email: " Legacy@EXAMPLE.com ", Verified: &now, PasswordHash: phpHash(t, "password"), Abilities: []string{"read"}, EncryptedTOTP: source.EncryptString(seed), Confirmed: &now, RecoveryHashes: []string{phpHash(t, "recovery1"), phpHash(t, "recovery2")}}
	snapshot := PHPSnapshot{Guard: f.cfg.Guard, Users: []PHPUser{user}, OTPWindow: 2}
	if err := f.ImportPHP(ctx, snapshot, source); err != nil {
		t.Fatal(err)
	}
	if err := f.ImportPHP(ctx, snapshot, source); err == nil {
		t.Fatal("overwrote existing account")
	}
	encoded, err := json.Marshal(snapshot)
	if err != nil || strings.Contains(string(encoded), user.PasswordHash) || strings.Contains(string(encoded), user.EncryptedTOTP) || strings.Contains(string(encoded), user.RecoveryHashes[0]) {
		t.Fatal("credentials serialized", err)
	}
	challenge := func() string {
		t.Helper()
		login, err := f.Attempt(ctx, "caller", "legacy@example.com", "password")
		if err != nil || login.Pair != nil || login.ChallengeToken == "" {
			t.Fatal("missing second factor", err)
		}
		return login.ChallengeToken
	}
	code := func() string {
		t.Helper()
		code, err := totp.GenerateCode(seed, f.nowAt)
		if err != nil {
			t.Fatal(err)
		}
		return code
	}
	token := challenge()
	_, err = f.CompleteChallenge(ctx, "caller", Challenge{Token: token, Code: code()})
	requireRefusal(t, err, 422, "code")
	f.nowAt = f.nowAt.Add(90 * time.Second)
	pair, err := f.CompleteChallenge(ctx, "caller", Challenge{Token: token, Code: code()})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := f.Verify(ctx, pair.AccessToken)
	if err != nil || claims == nil || claims.Subject != user.Subject || claims.Scope != "read" {
		t.Fatal("identity or grants changed", err)
	}
	tokens := []string{challenge(), challenge()}
	results := make(chan error, len(tokens))
	var wg sync.WaitGroup
	for _, token := range tokens {
		wg.Go(func() {
			_, err := f.CompleteChallenge(ctx, "caller", Challenge{Token: token, RecoveryCode: "recovery1"})
			results <- err
		})
	}
	wg.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		} else {
			requireRefusal(t, err, 422, "code")
		}
	}
	if successes != 1 {
		t.Fatal("recovery code successful spends", successes)
	}
	replacement, err := f.RegenerateRecoveryCodes(ctx, user.Subject)
	if err != nil {
		t.Fatal(err)
	}
	token = challenge()
	_, err = f.CompleteChallenge(ctx, "caller", Challenge{Token: token, RecoveryCode: "recovery2"})
	requireRefusal(t, err, 422, "code")
	if _, err = f.CompleteChallenge(ctx, "caller", Challenge{Token: token, RecoveryCode: replacement[0]}); err != nil {
		t.Fatal(err)
	}
	if _, err = f.Register(ctx, "caller", Registration{Email: "after-import@example.com", Name: "Next", Password: "password", PasswordConfirmation: "password"}); err != nil {
		t.Fatal(err)
	}
}

func TestPHPImportRollback(t *testing.T) {
	t.Parallel()
	f := setup(t, importConfig)
	source := phpSource(t)
	ctx := t.Context()
	now := f.nowAt.Unix()
	u := PHPUser{Subject: str.UUID(), Email: "first@example.com", PasswordHash: phpHash(t, "password")}
	for name, change := range map[string]func(*PHPUser){
		"duplicate subject":       func(r *PHPUser) { r.Subject = u.Subject },
		"normalized collision":    func(r *PHPUser) { r.Email = " FIRST@example.com" },
		"invalid subject":         func(r *PHPUser) { r.Subject = "../" },
		"argon":                   func(r *PHPUser) { r.PasswordHash = "$argon2id$" },
		"missing seed":            func(r *PHPUser) { r.Confirmed = &now },
		"unreadable seed":         func(r *PHPUser) { r.EncryptedTOTP = phpSource(t).EncryptString("seed") },
		"orphan recovery":         func(r *PHPUser) { r.RecoveryHashes = []string{u.PasswordHash} },
		"missing passkey support": func(r *PHPUser) { r.Passkeys = []PHPPasskey{{ID: "unknown"}} },
	} {
		t.Run(name, func(t *testing.T) {
			r := u
			r.Email = "other@example.com"
			r.Subject = str.UUID()
			change(&r)
			err := f.ImportPHP(ctx, PHPSnapshot{Guard: "api", Users: []PHPUser{u, r}}, source)
			if err == nil || strings.Contains(err.Error(), u.Email) || strings.Contains(err.Error(), u.PasswordHash) {
				t.Fatal("invalid import or secret in error")
			}
			var count int
			if err = f.row(ctx, "SELECT COUNT(*) FROM lukk_users").Scan(&count); err != nil || count != 0 {
				t.Fatal("partial import", err)
			}
		})
	}
	if err := f.ImportPHP(ctx, PHPSnapshot{Guard: "other", Users: []PHPUser{u}}, source); err == nil {
		t.Fatal("cross-guard import")
	}
	if err := setup(t, nil).ImportPHP(ctx, PHPSnapshot{Guard: "api", Users: []PHPUser{u}}, source); err == nil {
		t.Fatal("lost subject")
	}
	u.EncryptedTOTP = source.EncryptString("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
	if err := f.ImportPHP(ctx, PHPSnapshot{Guard: "api", Users: []PHPUser{u}}, source); err != nil {
		t.Fatal(err)
	}
	result, err := f.Attempt(ctx, "caller", u.Email, "password")
	if err != nil || result.Pair == nil {
		t.Fatal("pending enrollment treated as confirmed", err)
	}
}

func TestPHPImportRSARecord(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := setup(t, func(c *Config) {
		importConfig(c)
		c.RPID = "localhost"
		c.Origins = []string{"http://localhost:8000"}
	})
	s.passkeyGuard = s.cfg.Guard
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	source := phpSource(t)
	enc := base64.RawURLEncoding.EncodeToString
	id := secret()
	input := PHPSnapshot{Guard: "api", RPID: "localhost", Users: []PHPUser{{Subject: "42", Passkeys: []PHPPasskey{{ID: id, SignCount: 8, Created: s.nowAt.Unix()}}}}}
	for _, alg := range []int{-37, -257} {
		pub, err := webauthncbor.Marshal(map[int]any{1: 3, 3: alg, -1: key.N.Bytes(), -2: []byte{1, 0, 1}})
		if err != nil {
			t.Fatal(err)
		}
		record, err := json.Marshal(object{"type": "public-key", "publicKeyCredentialId": id, "userHandle": enc([]byte("42")), "credentialPublicKey": enc(pub), "counter": 3, "aaguid": "00000000-0000-0000-0000-000000000000", "uvInitialized": true, "backupEligible": true, "backupStatus": true})
		if err != nil {
			t.Fatal(err)
		}
		input.Users[0].Passkeys[0].EncryptedPublicKey = source.EncryptString(string(record))
		err = s.ImportPHP(ctx, input, source)
		if alg == -37 {
			if err == nil {
				t.Fatal("accepted PS256 outside the PHP algorithm list")
			}
		} else if err != nil {
			t.Fatal(err)
		}
	}
	var guard string
	if err := s.row(ctx, "SELECT guard_name FROM lukk_credentials WHERE id=?", id).Scan(&guard); err != nil || guard != s.cfg.Guard {
		t.Fatal("unscoped PHP credential", err)
	}
	q := request{Server: s.Server}
	if err = q.withAccount(ctx, 0, "42", func() error {
		user, err := q.credentials()
		if err != nil {
			return err
		}
		if len(user.credentials) != 1 {
			t.Fatal("wrong number of credentials")
		}
		c := user.credentials[0]
		if !c.Flags.BackupEligible || !c.Flags.BackupState || !c.Flags.UserVerified || c.Authenticator.SignCount != 8 {
			t.Fatal("credential state changed during import")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
