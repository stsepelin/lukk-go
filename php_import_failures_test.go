//go:build integration

package lukk

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/db"
)

const importedSeed = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

type interruptImport struct {
	SubjectUsers
	cancel context.CancelFunc
}

func (s interruptImport) ResolveSubject(ctx context.Context, subject string) (int64, error) {
	id, err := s.SubjectUsers.ResolveSubject(ctx, subject)
	s.cancel()
	return id, err
}

type cancelAfterLookup struct {
	SubjectUsers
	cancel context.CancelFunc
}

func (s cancelAfterLookup) FindByID(ctx context.Context, id int64) (models.User, error) {
	u, err := s.SubjectUsers.FindByID(ctx, id)
	if err == nil {
		err = db.AfterCommit(ctx, func(context.Context) error { s.cancel(); return nil })
	}
	return u, err
}

func TestImportValidationAndCancellation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	source := phpSource(t)
	f := setup(t, importConfig)
	user := PHPUser{Subject: "42", Name: "User", Email: "a@example.com", PasswordHash: phpHash(t, "password")}
	run := func(u PHPUser) error { return f.ImportPHP(ctx, PHPSnapshot{Guard: "api", Users: []PHPUser{u}}, source) }
	for name, change := range map[string]func(*PHPUser){
		"invalid email":           func(u *PHPUser) { u.Email = "invalid" },
		"missing email":           func(u *PHPUser) { u.Email = "" },
		"invalid username":        func(u *PHPUser) { u.Username = "a\x00b" },
		"invalid ability":         func(u *PHPUser) { u.Abilities = []string{"bad ability"} },
		"unsupported TOTP secret": func(u *PHPUser) { u.EncryptedTOTP = source.EncryptString("ABC") },
		"unsupported recovery hash": func(u *PHPUser) {
			u.EncryptedTOTP = source.EncryptString(importedSeed)
			u.RecoveryHashes = []string{"raw"}
		},
		"incompatible two-factor": func(u *PHPUser) {
			u.EncryptedTOTP = source.EncryptString(importedSeed)
			u.RecoveryHashes = make([]string, 101)
		},
	} {
		u := user
		change(&u)
		if err := run(u); err == nil || !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), "bad ability") {
			t.Errorf("%s: %v", name, err)
		}
	}
	f.cfg.Identifier = "username"
	if err := run(user); err == nil || !strings.Contains(err.Error(), "missing login") {
		t.Fatal(err)
	}
	user.Username = "Alice"
	user.Email = ""
	if err := run(user); err != nil {
		t.Fatal(err)
	}
	if login, err := f.Attempt(ctx, "client", "alice", "password"); err != nil || login.Pair == nil {
		t.Fatal("username login", err)
	}
	if enrollment, err := f.EnableTwoFactor(ctx, "42"); err != nil || !strings.Contains(enrollment.URI, "42") {
		t.Fatal("missing fallback subject", err)
	}
	if !errors.Is(importFailure(context.Canceled), context.Canceled) {
		t.Fatal("cancellation lost")
	}
	canceled, cancel := context.WithCancel(ctx)
	defer cancel()
	f.cfg.Users = interruptImport{SubjectUsers{}, cancel}
	user.Subject = "43"
	user.Username = "Bob"
	err := f.ImportPHP(canceled, PHPSnapshot{Guard: "api", Users: []PHPUser{user, user}}, source)
	if !errors.Is(err, context.Canceled) {
		t.Fatal("import ignored cancellation", err)
	}
	var count int
	if err = f.row(ctx, "SELECT COUNT(*) FROM lukk_users").Scan(&count); err != nil || count != 1 {
		t.Fatal("partial import", err, count)
	}
}

func TestImportPasskeyAndRecoveryRollback(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	fail := ""
	database := failureDatabase(t, func(query string, _ []driver.NamedValue) error {
		if fail != "" && strings.Contains(strings.ToLower(query), fail) {
			return errors.New("sensitive driver data")
		}
		return nil
	})
	cfg := testConfig()
	importConfig(&cfg)
	keyConfig(&cfg)
	f, err := NewWithDatabase(database, cfg)
	if err != nil {
		t.Fatal(err)
	}
	source := phpSource(t)
	pub, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cose := func(fields map[int]any) []byte {
		raw, err := webauthncbor.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if supportedPHPKey([]byte{0xff}) || supportedPHPKey(cose(map[int]any{1: 1, 3: -8, -1: 6, -2: make([]byte, 32)})) {
		t.Fatal("unsupported COSE key")
	}
	raw := cose(map[int]any{1: 2, 3: -7, -1: 1, -2: pub.X.FillBytes(make([]byte, 32)), -3: pub.Y.FillBytes(make([]byte, 32))})
	enc := base64.RawURLEncoding.EncodeToString
	id := secret()
	counter := uint32(3)
	record := spomkyCredential{ID: id, UserHandle: enc([]byte("42")), Type: "public-key", PublicKey: enc(raw), Counter: &counter, AAGUID: "00000000-0000-0000-0000-000000000000"}
	encrypt := func(rec spomkyCredential) PHPPasskey {
		data, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		return PHPPasskey{ID: id, EncryptedPublicKey: source.EncryptString(string(data)), Created: 123}
	}
	user := PHPUser{Subject: "42", EncryptedTOTP: source.EncryptString(importedSeed), RecoveryHashes: []string{phpHash(t, "code")}}
	run := func(want string, keys ...PHPPasskey) {
		t.Helper()
		user.Passkeys = keys
		err := f.ImportPHP(ctx, PHPSnapshot{Guard: "api", RPID: "localhost", Users: []PHPUser{user}}, source)
		if want == "" {
			if err != nil {
				t.Fatal(err)
			}
			return
		}
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "sensitive") {
			t.Fatal(want, err)
		}
		var n int
		if err = f.row(ctx, "SELECT COUNT(*) FROM lukk_users").Scan(&n); err != nil || n != 0 {
			t.Fatal("partial import", err)
		}
	}
	key := encrypt(record)
	for _, identity := range []string{"", id + "\n", enc(make([]byte, 1024))} {
		r := record
		r.ID = identity
		invalid := encrypt(r)
		invalid.ID = identity
		run("identity mismatch", invalid)
	}
	// At the WebAuthn limit, the identity is valid and processing reaches the public key.
	boundary := record
	boundary.ID = enc(make([]byte, 1023))
	boundary.PublicKey = "!"
	limitKey := encrypt(boundary)
	limitKey.ID = boundary.ID
	run("unsupported passkey public key", limitKey)
	wrongID := record
	wrongID.ID = secret()
	run("identity mismatch", encrypt(wrongID))
	brokenGUID := record
	brokenGUID.AAGUID = "00"
	run("invalid passkey metadata", encrypt(brokenGUID))
	invalidName := key
	invalidName.Name = new("bad\x00name")
	run("invalid passkey metadata", invalidName)
	run("cannot decode", PHPPasskey{ID: id})
	other := record
	other.UserHandle = enc([]byte("43"))
	run("identity mismatch", encrypt(other))
	other = record
	other.Counter = nil
	run("invalid passkey metadata", encrypt(other))
	run("duplicate passkey", key, key)
	for _, table := range []string{"lukk_recovery", "lukk_credentials"} {
		fail = "insert into " + table
		run("could not store", key)
	}
	fail = ""
	box := f.box
	f.box = nil
	q := request{Server: f, a: &account{handle: "42"}}
	if err := q.importPasskey(key, source); err == nil || !strings.Contains(err.Error(), "cannot seal") {
		t.Fatal(err)
	}
	f.box = box
	run("", key)
}

func TestImportedRecoveryFailures(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f, fault := faultFixture(t, func(c *Config) { importConfig(c); c.NoLoginTimebox = false })
	source := phpSource(t)
	now := f.nowAt.Unix()
	user := PHPUser{Subject: "42", Email: "user@example.com", PasswordHash: phpHash(t, "password"), EncryptedTOTP: source.EncryptString(importedSeed), Confirmed: &now, RecoveryHashes: []string{phpHash(t, "primary-code"), phpHash(t, "second-code")}}
	snapshot := PHPSnapshot{Guard: "api", Users: []PHPUser{user}}
	f.cfg.Users = badImportOwner{SubjectUsers{}}
	if err := f.ImportPHP(ctx, snapshot, source); err == nil || !strings.Contains(err.Error(), "inconsistent imported identity") {
		t.Fatal(err)
	}
	f.cfg.Users = SubjectUsers{}
	if err := f.ImportPHP(ctx, snapshot, source); err != nil {
		t.Fatal(err)
	}
	q := request{Server: f.Server}
	q.a = &account{handle: "handle", totp: f.box.Seal(nil, nil, []byte(phpFactorPrefix+"corrupt"), []byte("handle"))}
	if err := q.forgetImportedCode("missing"); err == nil || !strings.Contains(err.Error(), "invalid imported") {
		t.Fatal(err)
	}
	q.a.totp = f.sealImportedFactor(importedSeed, []string{"hash"}, q.a.handle)
	if err := q.forgetImportedCode("missing"); err == nil || !strings.Contains(err.Error(), "inconsistent") {
		t.Fatal(err)
	}
	f.cfg.BlockUnverified = true
	_, err := f.ChallengeTwoFactor(ctx, "42", "client", "", "primary-code")
	requireRefusal(t, err, 403, "")
	f.cfg.BlockUnverified = false
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	f.cfg.Users = cancelAfterLookup{SubjectUsers{}, cancel}
	if _, err = q.prepareRecovery(cctx, "42", "primary-code"); !errors.Is(err, context.Canceled) {
		t.Fatal("hashing after cancellation", err)
	}
	f.cfg.Users = SubjectUsers{}
	fault.retry(t, "spend imported code", func() error { _, err := f.ChallengeTwoFactor(ctx, "42", "client", "", "primary-code"); return err })
	f.cfg.RateMultiplier = 1
	f.cfg.Limits = map[string]RateLimit{"otp-account": {Attempts: 1, DecaySeconds: 60}}
	if _, err := q.prepareRecovery(ctx, "42", "primary-code"); err != nil {
		t.Fatal(err)
	}
	_, err = q.prepareRecovery(ctx, "42", "second-code")
	requireRefusal(t, err, 429, "")
	fault.retry(t, "replace imported codes", func() error { _, err := f.RegenerateRecoveryCodes(ctx, "42"); return err })
}

type badImportOwner struct{ SubjectUsers }

func (badImportOwner) FindByID(context.Context, int64) (models.User, error) {
	return models.User{ID: 99}, nil
}

func TestImportCompatibilityBoundaries(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) { importConfig(c); keyConfig(c) })
	ctx := t.Context()
	source := phpSource(t)
	snapshot := PHPSnapshot{Guard: "api", OTPWindow: 10, RPID: "localhost"}
	if err := f.ImportPHP(ctx, snapshot, source); err != nil {
		t.Fatal(err)
	}
	base := PHPUser{Subject: "42", Name: "User", Username: "user", Email: "a@example.com", PasswordHash: phpHash(t, "password")}
	for _, tc := range []struct {
		name, want string
		change     func(*PHPUser)
	}{
		{"name", "invalid subject or name", func(u *PHPUser) { u.Name = "bad\x00name" }},
		{"verified without email", "missing email", func(u *PHPUser) { u.Email = ""; u.Verified = new(int64(1)); f.cfg.Identifier = "username" }},
		{"required verification", "missing email", func(u *PHPUser) { u.Email = ""; f.cfg.Identifier = "username"; f.cfg.EmailVerification = true }},
		{"reset email", "missing email", func(u *PHPUser) { u.Email = ""; f.cfg.Identifier = "username"; f.cfg.PasswordReset = true }},
		{"bad passkey handle", "incompatible passkey", func(u *PHPUser) { u.Subject = strings.Repeat("x", 44); u.Passkeys = []PHPPasskey{{}} }},
		{"mismatched RP", "incompatible passkey", func(u *PHPUser) { snapshot.RPID = "other.test"; u.Passkeys = []PHPPasskey{{}} }},
		{"missing RP", "incompatible passkey", func(u *PHPUser) { snapshot.RPID = ""; u.Passkeys = []PHPPasskey{{}} }},
		{"disabled factor", "incompatible two-factor", func(u *PHPUser) { f.cfg.TwoFactor = false; u.EncryptedTOTP = source.EncryptString(importedSeed) }},
		{"malformed seed", "unsupported TOTP secret", func(u *PHPUser) { u.EncryptedTOTP = source.EncryptString(strings.Repeat("!", 32)) }},
		{"extra newline", "unsupported TOTP secret", func(u *PHPUser) { u.EncryptedTOTP = source.EncryptString(importedSeed + "\n") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, original := f.cfg, snapshot
			defer func() { f.cfg, snapshot = cfg, original }()
			u := base
			tc.change(&u)
			snapshot.Users = []PHPUser{u}
			if err := f.ImportPHP(ctx, snapshot, source); err == nil || !strings.HasPrefix(err.Error(), "PHP account 1: "+tc.want) {
				t.Fatal(err)
			}
		})
	}
}

func TestImportFactorPrerequisites(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	source := phpSource(t)
	f := setup(t, func(c *Config) { importConfig(c); keyConfig(c) })
	user := PHPUser{Subject: strings.Repeat("x", 43), Passkeys: []PHPPasskey{{ID: "unused"}}}
	snapshot := PHPSnapshot{Guard: "api", RPID: "localhost", Users: []PHPUser{user}}
	if err := f.ImportPHP(ctx, snapshot, source); err == nil || !strings.Contains(err.Error(), "cannot decode PHP passkey") {
		t.Fatal(err)
	}
	if err := f.ImportPHP(ctx, snapshot, nil); err == nil || !strings.Contains(err.Error(), "incompatible passkey") {
		t.Fatal(err)
	}
	f.wa = nil
	if err := f.ImportPHP(ctx, snapshot, source); err == nil || !strings.Contains(err.Error(), "incompatible passkey") {
		t.Fatal(err)
	}
	user = PHPUser{Subject: "42", Email: "a@example.com", PasswordHash: phpHash(t, "password"), EncryptedTOTP: source.EncryptString(importedSeed), RecoveryHashes: make([]string, 100)}
	snapshot.Users[0] = user
	if err := f.ImportPHP(ctx, snapshot, source); err == nil || !strings.Contains(err.Error(), "unsupported recovery hash") {
		t.Fatal(err)
	}
}

func TestImportedRecoveryAccountPolicy(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t, importConfig)
	source := phpSource(t)
	code := strings.Repeat("x", 72)
	hash := phpHash(t, code)
	user := PHPUser{Subject: "42", Email: "a@example.com", PasswordHash: phpHash(t, "password"), EncryptedTOTP: source.EncryptString(importedSeed), RecoveryHashes: []string{hash}, Confirmed: new(int64(1))}
	if err := f.ImportPHP(ctx, PHPSnapshot{Guard: "api", Users: []PHPUser{user}}, source); err != nil {
		t.Fatal(err)
	}
	f.cfg.EmailVerification = true
	for _, blocked := range []bool{true, false} {
		f.cfg.BlockUnverified = blocked
		q := request{Server: f.Server}
		check, err := q.prepareRecovery(ctx, "42", code)
		if err != nil || (check.match == hash) == blocked {
			t.Fatal("account policy", blocked, err)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	for _, bad := range []string{code + "x", "x\x00"} {
		if _, err := (recoveryCheck{}).matchHashes(canceled, bad, []string{hash}); err != nil {
			t.Fatal("invalid code reached hash verifier", err)
		}
	}
	if ok, err := f.UseRecoveryCode(ctx, "42", code); err != nil || !ok {
		t.Fatal(err)
	}
	q := request{Server: f.Server}
	check, err := q.prepareRecovery(ctx, "42", code)
	if err != nil || check.id != 0 {
		t.Fatal("spent last hash still reserved a check", err)
	}
	a, err := f.factorOwner(ctx, "42")
	if err != nil {
		t.Fatal(err)
	}
	seed, hashes, err := f.openFactor(a)
	if err != nil || seed != importedSeed || len(hashes) != 0 {
		t.Fatal("incorrect enrollment after last code", err)
	}
}
