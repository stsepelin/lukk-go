//go:build integration && conformance

package lukk

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/pquerna/otp/totp"
	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/db"
	"go.laravel.com/model"
)

func replayAccountPolicy(t *testing.T, raw json.RawMessage) any {
	t.Helper()
	in := probeRead[[2]json.RawMessage](t, raw)
	kind := probeRead[string](t, in[0])
	switch kind {
	case "bindingChanged", "binding", "spellings", "nfkc", "fallback", "noPassword", "resetURL":
		return replayAccountPassword(t, kind, in[1])
	case "forgetMissing", "exportLocks", "exportTime", "exportPhone":
		return replayAccountExport(t, kind, in[1])
	case "guardPrune", "prune", "pruneMissing", "pruneOpaque":
		return replayAccountPrune(t, kind, in[1])
	case "credentialType", "ownCredentials", "idsJSON", "duplicateCredential", "verifiedStep", "missingRP", "rpOptions", "storedCounter":
		return replayAccountKeys(t, kind, in[1])
	case "identifierField", "missingField", "register", "hostRegistration":
		return replayAccountRegistration(t, kind, in[1])
	case "passwordChange":
		return replayAccountChange(t, probeRead[string](t, in[1]))
	case "factor", "otpWindow", "factorPrivacy", "recoveryFormat", "recoverySpend":
		return replayAccountFactor(t, kind, in[1])
	}
	t.Fatalf("unknown account case %s", kind)
	return nil
}

// Capture only validation keys. Provider errors can contain private values.
func accountRejection(t *testing.T, err error) []any {
	t.Helper()
	var refusal *AuthError
	if !errors.As(err, &refusal) {
		t.Fatal("expected account validation failure")
	}
	return []any{refusal.Status, slices.Sorted(maps.Keys(refusal.Fields))}
}

func replayAccountFactor(t *testing.T, kind string, raw json.RawMessage) any {
	t.Helper()
	ctx := t.Context()
	mode := ""
	if kind == "factor" {
		mode = probeRead[string](t, raw)
	}
	f := setup(t, func(c *Config) {
		c.TwoFactor = true
		switch kind {
		case "otpWindow":
			c.OTPWindow = probeRead[int](t, raw)
		case "recoverySpend":
			importConfig(c)
		}
		if mode == "empty" || mode == "emptyConfirm" {
			c.OTP = factorProbe{verify: func() { t.Fatal("empty seed reached permissive verifier") }}
		}
	})
	if kind == "recoverySpend" {
		// PHP's legacy object keys do not survive import. Preserve and test the
		// two independent salted hashes and each code's one-use marker.
		source := phpSource(t)
		user := PHPUser{
			Subject: "42", Email: "user@example.com", PasswordHash: phpHash(t, "password"),
			EncryptedTOTP: source.EncryptString(importedSeed), Confirmed: new(f.nowAt.Unix()),
			RecoveryHashes: []string{phpHash(t, "one"), phpHash(t, "two")},
		}
		if err := f.ImportPHP(ctx, PHPSnapshot{Guard: "api", Users: []PHPUser{user}}, source); err != nil {
			t.Fatal(err)
		}
		remaining := func() int {
			n, err := f.RecoveryCodesRemaining(ctx, "42")
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
		before := remaining()
		spent, err := f.UseRecoveryCode(ctx, "42", "two")
		if err != nil {
			t.Fatal(err)
		}
		return []any{before, spent, remaining()}
	}
	f.register(t)
	if kind == "recoveryFormat" {
		codes, err := f.GenerateRecoveryCodes(ctx, "1", probeRead[int](t, raw))
		if err != nil {
			t.Fatal(err)
		}
		shape := regexp.MustCompile("^[A-Za-z0-9]{10}-[A-Za-z0-9]{10}$")
		valid := 0
		for _, code := range codes {
			if shape.MatchString(code) {
				valid++
			}
		}
		slices.Sort(codes)
		return []int{len(slices.Compact(codes)), valid}
	}
	if kind == "factorPrivacy" {
		if _, err := f.EnableTwoFactor(ctx, "1"); err != nil {
			t.Fatal(err)
		}
		u, err := f.cfg.Users.FindByID(f.db.Context(ctx), 1)
		if err != nil || len(u.TOTP) == 0 {
			t.Fatal("missing enrollment")
		}
		data, err := json.Marshal(u)
		if err != nil {
			t.Fatal(err)
		}
		fields := probeRead[object](t, data)
		secret, recovery := false, false
		for _, k := range []string{"TOTP", "totp", "two_factor_secret"} {
			_, found := fields[k]
			secret = secret || found
		}
		for _, k := range []string{"RecoveryCodes", "recovery_codes", "two_factor_recovery_codes"} {
			_, found := fields[k]
			recovery = recovery || found
		}
		return []bool{secret, recovery}
	}
	// Fix the seed and clock to prevent accidental collisions between steps.
	const seed = "JBSWY3DPEHPK3PXP"
	f.nowAt = time.Unix(1_700_000_000, 0)
	var handle string
	if err := f.row(ctx, "SELECT handle FROM lukk_users WHERE id=1").Scan(&handle); err != nil {
		t.Fatal(err)
	}
	stored := f.box.Seal(nil, nil, []byte(seed), []byte(handle))
	confirmed := new(f.nowAt.Unix())
	subject := "1"
	switch mode {
	case "deleted":
		subject = "999999"
	case "absent":
		stored = nil
		confirmed = nil
	case "corrupt":
		stored = []byte("unreadable")
	case "unreadable":
		stored = f.box.Seal(nil, nil, []byte(seed), []byte("different-handle"))
	case "empty", "emptyConfirm":
		stored = f.box.Seal(nil, nil, nil, []byte(handle))
		if mode == "emptyConfirm" {
			confirmed = nil
		}
	case "pending":
		confirmed = nil
	}
	if _, err := f.db.ExecContext(ctx, "UPDATE lukk_users SET totp=?,confirmed=? WHERE id=1", stored, confirmed); err != nil {
		t.Fatal(err)
	}
	if mode == "emptyConfirm" {
		return accountRejection(t, f.ConfirmTwoFactor(ctx, subject, "client", "123456"))
	}
	verify := func(steps int) error {
		code, err := totp.GenerateCode(seed, f.nowAt.Add(time.Duration(steps)*30*time.Second))
		if err != nil {
			t.Fatal("OTP generation failed")
		}
		if mode == "empty" {
			code = "123456"
		}
		_, err = f.ChallengeTwoFactor(ctx, subject, "client", code, "")
		return err
	}
	if kind == "otpWindow" {
		far := verify(-2)
		if far != nil {
			requireRefusal(t, far, 422, "code")
		}
		return []bool{far == nil, verify(1) == nil}
	}
	return accountRejection(t, verify(0))
}

func replayAccountPassword(t *testing.T, kind string, raw json.RawMessage) any {
	t.Helper()
	if kind == "resetURL" {
		return appendQuery(probeRead[string](t, raw), "token=PLACEHOLDER&email="+url.QueryEscape("a@b.c"))
	}
	if kind == "binding" || kind == "bindingChanged" {
		// Compare properties of the challenge binding, never its secret bytes.
		a := account{handle: secret(), password: []byte(bcryptForLogin(t, "password", 4))}
		if probeRead[bool](t, raw) {
			a.password = nil
		}
		nonce := secret()
		binding := func() []byte { return a.factorBinding(nonce, "pwd") }
		first := binding()
		if kind == "binding" {
			return []any{len(first), bytes.Equal(first, binding()), bytes.Equal(first, make([]byte, len(first)))}
		}
		carried, same := bytes.Contains(first, a.password), bytes.Equal(first, binding())
		a.password = []byte(bcryptForLogin(t, "different", 4))
		return []any{carried, len(first), same, !bytes.Equal(first, binding())}
	}
	s, err := configure(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	q := request{Server: s}
	const composed = "Café-passphrase-1"
	const decomposed = "Cafe\u0301-passphrase-1"
	const invalid = "bad\xffbytes"
	attempts := func(typed, accepted string) (string, []string) {
		var tried []string
		matched, _ := q.matchPassword(func(candidate, _ string) bool { tried = append(tried, candidate); return candidate == accepted }, s.dummy, typed, false)
		return matched, tried
	}
	switch kind {
	case "nfkc":
		// Read the normalized spelling passed to a real registration validator.
		normalize := func(value string) string {
			stop := errors.New("observed spelling")
			var got string
			s.cfg.Hooks.RegistrationRules = func(_ context.Context, input RegistrationInput) (object, error) {
				got = input.NormalizedPassword
				return nil, stop
			}
			q.body = object{"password": value}
			if err := q.applyRegistrationRules(t.Context()); !errors.Is(err, stop) {
				t.Fatal("normalization observer did not run")
			}
			return got
		}
		return []bool{normalize(decomposed) == composed, normalize(composed) == composed, normalize("pass１") == "pass1", normalize("plain-ascii") == "plain-ascii", normalize("") == "", normalize(invalid) == invalid}
	case "spellings":
		_, a := attempts(decomposed, "")
		_, b := attempts(composed, "")
		_, c := attempts(invalid, "")
		return []bool{slices.Equal(a, []string{decomposed, composed}), slices.Equal(b, []string{composed}), slices.Equal(c, []string{invalid})}
	case "fallback":
		matched, tried := attempts(decomposed, composed)
		rejected, _ := attempts(decomposed, "")
		return []bool{matched == composed, slices.Equal(tried, []string{decomposed, composed}), rejected == ""}
	default:
		q.checkPassword(t.Context(), nil, strings.Repeat("a", 80), false)
		return q.partialMatch
	}
}

func replayAccountRegistration(t *testing.T, kind string, raw json.RawMessage) any {
	t.Helper()
	if kind == "identifierField" {
		s, err := configure(testConfig())
		if err != nil {
			t.Fatal(err)
		}
		return []bool{s.UsernameField() == "email", s.UsernameField() == ""}
	}
	input := Registration{Name: "Ada", Email: "a@b.test", Password: "password", PasswordConfirmation: "password"}
	if kind == "hostRegistration" {
		host := memberUsers()
		host.New = func(_ context.Context, u models.User, _ object) (hostMember, error) {
			return hostMember{ID: 7, Name: u.Name, Email: *u.Email, Password: string(u.Password)}, nil
		}
		f := setup(t, func(c *Config) { c.Users = host })
		ctx := f.db.Context(t.Context())
		createHostTables(t, ctx)
		res, err := f.Register(ctx, "client", input)
		if err != nil || res.Pair == nil {
			t.Fatal("host registration failed", err)
		}
		claims, err := f.verifyAccess(ctx, res.Pair.AccessToken, true)
		checkAccountCase(t, err)
		return claims.Subject
	}
	if kind == "missingField" {
		fields := probeRead[[2]string](t, raw)
		f := setup(t, func(c *Config) {
			c.Identifier = fields[0]
			c.Hooks.RegistrationRules = func(_ context.Context, in RegistrationInput) (object, error) {
				delete(in.Fields, fields[1])
				return in.Fields, nil
			}
		})
		input.Extra = object{fields[0]: input.Email}
		res, err := f.Register(t.Context(), "client", input)
		var refusal *AuthError
		return res.Pair == nil && errors.As(err, &refusal) && refusal.Fields[fields[1]] != ""
	}
	mode := probeRead[string](t, raw)
	f := setup(t, nil)
	if mode == "incomplete" {
		input.Name, input.Password, input.PasswordConfirmation = "", "", ""
	} else {
		if mode == "existing" {
			f.register(t)
		}
		f.cfg.Hooks.RegisterUsing = func(_ context.Context, user *models.User, _ object) error {
			// A typed Go hook can omit the insert or return another account's
			// ID, but it cannot return PHP's invalid scalar.
			if mode == "existing" {
				user.ID = 1
			}
			return nil
		}
	}
	res, err := f.Register(t.Context(), "client", input)
	if mode == "incomplete" {
		requireRefusal(t, err, 422, "password")
	} else if err == nil || !strings.Contains(err.Error(), "registration hook must create a new account") {
		t.Fatal("registration did not enforce account ownership")
	}
	return []bool{!res.Registered && res.Pair == nil}
}

func replayAccountChange(t *testing.T, mode string) any {
	t.Helper()
	ctx := t.Context()
	moved := &competingPasswordChange{}
	deleted := &changeSessionRace{}
	f := setup(t, func(c *Config) {
		c.Users = moved
		if mode == "deleted" {
			c.Users = deleted
		}
		if mode == "locked" {
			c.LockoutAttempts = 1
		}
	})
	access, _ := f.register(t)
	winner := bcryptForLogin(t, "owner-recovered-1", 4)
	moved.winner = winner
	deleted.after = func() error {
		_, err := f.db.ExecContext(ctx, "DELETE FROM lukk_users WHERE id=1")
		return err
	}
	err := f.ChangePassword(ctx, "client", access, PasswordChange{CurrentPassword: "password", Password: "new-password-1", PasswordConfirmation: "new-password-1"})
	result := accountRejection(t, err)
	if mode == "deleted" {
		var count int
		if e := f.row(ctx, "SELECT count(*) FROM lukk_users").Scan(&count); e != nil || count != 0 || deleted.after != nil {
			t.Fatal("deleted account restored")
		}
	} else {
		u, e := moved.DatabaseUsers.FindByID(f.db.Context(ctx), 1)
		if e != nil || string(u.Password) != winner || moved.winner != "" {
			t.Fatal("competing reset overwritten")
		}
		if mode == "locked" {
			lock, e := f.cfg.Lockouts.Find(f.db.Context(ctx), LockoutSubject{UserID: 1, Purpose: "confirm", Guard: f.GuardName()})
			if e != nil || lock.Locked == nil || lock.Attempts != 1 {
				t.Fatal("missing failed-confirmation lockout")
			}
		}
	}
	return result
}

func checkAccountCase(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func replayAccountExport(t *testing.T, kind string, raw json.RawMessage) any {
	t.Helper()
	f := setup(t, nil)
	ctx := f.db.Context(t.Context())
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := db.Exec(ctx, query, args...)
		checkAccountCase(t, err)
	}
	if kind == "forgetMissing" {
		exec("DROP TABLE lukk_lockouts")
		return f.cfg.Lockouts.Forget(ctx, 1, nil) == nil
	}
	f.register(t)
	export := func() object {
		data, err := f.ExportAccount(ctx, "1")
		checkAccountCase(t, err)
		return data
	}
	switch kind {
	case "exportPhone":
		f.cfg.Identifier = "phone"
		exec("UPDATE lukk_users SET username=? WHERE id=1", probeRead[int](t, raw))
		return export()["account"].(object)["identifier"]
	case "exportTime":
		at, err := time.Parse("2006-01-02 15:04:05", probeRead[string](t, raw))
		checkAccountCase(t, err)
		exec("UPDATE lukk_users SET confirmed=? WHERE id=1", at.Unix())
		when := export()["two_factor"].(object)["confirmed_at"]
		exec("UPDATE lukk_users SET confirmed=NULL WHERE id=1")
		return []any{when, export()["two_factor"].(object)["confirmed_at"]}
	default:
		return export()["lockouts"]
	}
}

func storeAccountKey(t *testing.T, ctx context.Context, s *Server, owner int64, id string) {
	t.Helper()
	ok, err := s.cfg.Passkeys.Store(s.passkeyContext(ctx), models.Passkey{ID: id, UserID: owner, Credential: []byte("cose")})
	checkAccountCase(t, err)
	if !ok {
		t.Fatal("duplicate account credential fixture")
	}
}

func replayAccountPrune(t *testing.T, kind string, raw json.RawMessage) any {
	t.Helper()
	if kind == "pruneMissing" {
		return replayPasskeyPrune(t, "missing") == int64(0)
	}
	var mode string
	if kind != "pruneOpaque" {
		mode = probeRead[string](t, raw)
	}
	var ctx context.Context
	var servers []*Server
	if kind == "prune" {
		f := setup(t, nil)
		f.register(t)
		ctx = f.db.Context(t.Context())
		servers = []*Server{f.Server}
		_, err := db.Exec(ctx, "INSERT INTO lukk_users(id,handle,password) VALUES(2,?,?)", secret(), []byte("unused"))
		checkAccountCase(t, err)
		storeAccountKey(t, ctx, f.Server, 1, "live")
		storeAccountKey(t, ctx, f.Server, 2, "ghost")
		_, err = db.Exec(ctx, "DELETE FROM lukk_users WHERE id=2")
		checkAccountCase(t, err)
		if mode == "legacy" {
			_, err = db.Exec(ctx, "ALTER TABLE lukk_credentials DROP COLUMN guard_name")
			checkAccountCase(t, err)
		}
	} else {
		client, admin, _, _ := installedHostGuards(t)
		ctx = client.Context()
		primary := From(ctx)
		servers = []*Server{primary, admin}
		target, namespace, subject := primary, "members", "1"
		switch mode {
		case "opaque", "remote":
			target, namespace = admin, "admins"
			if mode == "opaque" {
				primary.cfg.Users = struct{ UserProvider }{primary.cfg.Users}
			} else {
				directory, err := Connect("sqlite::memory:")
				checkAccountCase(t, err)
				defer directory.Close()
				createHostTables(t, directory.Context(t.Context()))
				provider := primary.cfg.Users.(HostUsers[hostMember])
				provider.Database = directory
				primary.cfg.Users = provider
			}
		case "provider":
			// This member has no counterpart in the admin directory.
			checkAccountCase(t, model.Create(ctx, &hostMember{ID: 4242, Name: "Member", Email: "member@example.test", Password: "unused"}))
			subject = "4242"
			_, err := primary.cfg.Users.(HostUsers[hostMember]).Link(ctx, subject)
			checkAccountCase(t, err)
		case "null":
			if primary.GuardName() != "api" {
				t.Fatal("unexpected default guard")
			}
		}
		owner, err := target.resolveSubject(ctx, subject)
		checkAccountCase(t, err)
		ghost := models.User{ProviderKey: new(namespace + ":999999"), Handle: secret(), Password: []byte{}}
		checkAccountCase(t, model.Create(ctx, &ghost))
		storeAccountKey(t, ctx, target, owner, "live")
		storeAccountKey(t, ctx, target, ghost.ID, "ghost")
		if kind == "pruneOpaque" {
			primary.cfg.Users = struct{ UserProvider }{primary.cfg.Users}
		}
	}
	var count int64
	for _, s := range servers {
		report, err := s.PruneWithReport(ctx, 1)
		checkAccountCase(t, err)
		count += report.Passkeys
	}
	exists := func(id string) bool {
		n, err := db.Table("lukk_credentials").WhereEq("id", id).Count(ctx)
		checkAccountCase(t, err)
		return n > 0
	}
	live, ghost := exists("live"), exists("ghost")
	if kind == "pruneOpaque" {
		if !live || !ghost {
			t.Fatal("removed unverified host credentials")
		}
		return count
	}
	if mode == "standalone" {
		return []bool{live, ghost}
	}
	return []any{count, live, ghost}
}

type phpIndexedKeys struct{ DatabasePasskeys }

func (phpIndexedKeys) CredentialIDsFor(context.Context, int64) ([]string, error) {
	ids := map[int]string{3: "a", 7: "b"}
	return []string{base64.RawURLEncoding.EncodeToString([]byte(ids[3])), base64.RawURLEncoding.EncodeToString([]byte(ids[7]))}, nil
}

func replayAccountKeys(t *testing.T, kind string, raw json.RawMessage) any {
	t.Helper()
	if kind == "missingRP" {
		// A completely absent Go block disables passkeys. Request a ceremony
		// without an RP ID so the constructor validates that prerequisite.
		c := testConfig()
		keyConfig(&c)
		c.RPID = ""
		_, err := configure(c)
		return err != nil && strings.Contains(err.Error(), "RP ID")
	}
	f := setup(t, func(c *Config) {
		keyConfig(c)
		if kind == "rpOptions" {
			var input struct {
				ID      string   `json:"rp_id"`
				Name    string   `json:"rp_name"`
				Origins []string `json:"origins"`
				UV      string   `json:"user_verification"`
			}
			checkAccountCase(t, json.Unmarshal(raw, &input))
			c.RPID, c.RPName, c.Origins, c.UserVerification = input.ID, input.Name, input.Origins, input.UV
		}
	})
	ctx := f.db.Context(t.Context())
	if kind == "storedCounter" {
		// A PHP driver can return the counter as text. Scan the same value
		// through database/sql, then read the sealed Go credential back.
		var row PHPPasskey
		checkAccountCase(t, f.row(ctx, "SELECT ?", probeRead[string](t, raw)).Scan(&row.SignCount))
		count, err := json.Marshal(row.SignCount)
		checkAccountCase(t, err)
		return replayPasskeyCounter(t, []json.RawMessage{count, json.RawMessage("[]")})
	}
	if kind == "credentialType" {
		start, err := f.StartPasskeyLogin(ctx, "client")
		checkAccountCase(t, err)
		_, err = f.FinishPasskeyLogin(ctx, "client", PasskeyAssertion{CeremonyID: start.CeremonyID, Credential: object{"id": 123}})
		return accountRejection(t, err)
	}
	key, access, proof := keyAccount(t, f)
	switch kind {
	case "rpOptions":
		opts, err := f.StartPasskeyRegistration(ctx, access, proof)
		checkAccountCase(t, err)
		return []any{opts.RelyingParty, opts.AuthenticatorSelection.UserVerification}
	case "verifiedStep":
		checkAccountCase(t, key.enroll(t, f, access, proof))
		token, err := f.FinishPasskeyConfirmation(ctx, "client", access, key.assertion(t, f, access))
		checkAccountCase(t, err)
		return token != ""
	case "duplicateCredential":
		storeAccountKey(t, ctx, f.Server, 1, "taken")
		exists := func(id string) bool {
			_, err := f.cfg.Passkeys.FindByCredentialID(ctx, id)
			if errors.Is(err, sql.ErrNoRows) {
				return false
			}
			checkAccountCase(t, err)
			return true
		}
		return []bool{exists("taken"), exists("free")}
	case "idsJSON":
		f.cfg.Passkeys = phpIndexedKeys{}
	case "ownCredentials":
		_, err := db.Exec(ctx, "INSERT INTO lukk_users(id,handle,password) VALUES(2,?,?)", secret(), []byte("unused"))
		checkAccountCase(t, err)
		for i, id := range []string{"mine", "theirs"} {
			storeAccountKey(t, ctx, f.Server, int64(i+1), base64.RawURLEncoding.EncodeToString([]byte(id)))
		}
	}
	opts, err := f.StartPasskeyConfirmation(ctx, "client", access)
	checkAccountCase(t, err)
	// Inspect the serialized options. Sparse PHP keys must never turn
	// allowCredentials into a JSON object in browser-facing responses.
	wire, err := json.Marshal(opts.Options)
	checkAccountCase(t, err)
	var response struct {
		IDs []protocol.CredentialDescriptor `json:"allowCredentials"`
	}
	checkAccountCase(t, json.Unmarshal(wire, &response))
	ids := make([]string, len(response.IDs))
	for i, desc := range response.IDs {
		ids[i] = string(desc.CredentialID)
	}
	if kind == "idsJSON" {
		b, err := json.Marshal(ids)
		checkAccountCase(t, err)
		return string(b)
	}
	return ids
}
