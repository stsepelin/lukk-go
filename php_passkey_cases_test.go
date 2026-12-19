//go:build integration && conformance

package lukk

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/model"
)

func replayPasskeyCase(t *testing.T, op string, raw json.RawMessage) any {
	t.Helper()
	switch op {
	case "pkCeremony":
		return replayWebAuthn(t, probeRead[[]json.RawMessage](t, raw))
	case "pkPrune":
		return replayPasskeyPrune(t, probeRead[string](t, raw))
	case "pkCounter":
		return replayPasskeyCounter(t, probeRead[[]json.RawMessage](t, raw))
	case "pkChallenges":
		return replayPasskeyRegistrations(t)
	}
	f := setup(t, keyConfig)
	ctx := f.db.Context(t.Context())
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []int64{7, 9} {
		_, err := db.Exec(ctx, "INSERT INTO lukk_users(id,handle,password) VALUES(?,?,?)", id, secret(), []byte("unused"))
		check(err)
	}
	input := probeRead[any](t, raw)
	repo := f.cfg.Passkeys
	store := func(key models.Passkey) {
		t.Helper()
		ok, err := repo.Store(ctx, key)
		check(err)
		if !ok {
			t.Fatal("could not create fixture passkey")
		}
	}
	found := func(id string) bool {
		t.Helper()
		_, err := repo.FindByCredentialID(ctx, id)
		if errors.Is(err, sql.ErrNoRows) {
			return false
		}
		check(err)
		return true
	}
	projection := func() []object {
		t.Helper()
		data, err := f.ExportAccount(ctx, "7")
		check(err)
		return data["passkeys"].([]object)
	}
	key := models.Passkey{ID: "a", UserID: 7, Credential: []byte("sealed")}
	switch op {
	case "pkDuplicate":
		key.ID = input.(string)
		store(key)
		key.UserID = 9
		added, err := repo.Store(ctx, key)
		check(err)
		return !added
	case "pkDelete":
		if input == "missing" {
			_, err := db.Exec(ctx, "DROP TABLE lukk_credentials")
			check(err)
			rows, err := repo.SummariesForUser(ctx, 1)
			check(err)
			return []any{len(rows), repo.DeleteForUser(ctx, 1) == nil}
		}
		key.ID = "mine"
		store(key)
		other, err := repo.Delete(ctx, 9, key.ID)
		check(err)
		kept := found(key.ID)
		own, err := repo.Delete(ctx, 7, key.ID)
		check(err)
		return []bool{other, kept, own, found(key.ID)}
	case "pkProjection":
		switch input {
		case "list":
			store(key)
			key.ID = "b"
			store(key)
			key.ID, key.UserID = "c", 9
			store(key)
			ids, err := repo.CredentialIDsFor(ctx, 7)
			check(err)
			slices.Sort(ids)
			rows := projection()
			return []any{ids, len(rows), slices.Sorted(maps.Keys(rows[0]))}
		case "raw":
			_, err := db.Exec(ctx, "INSERT INTO lukk_credentials(id,user_id,credential) VALUES('raw',7,?)", []byte("x"))
			check(err)
			row := projection()[0]
			return object{"credential_id": row["credential_id"], "created_at": row["created_at"], "last_used_at": row["last_used_at"]}
		case "hidden":
			key.ID, key.AAGUID = "cred-hidden", new("aaguid-x")
			store(key)
			loaded, err := repo.FindByCredentialID(ctx, key.ID)
			check(err)
			data, err := json.Marshal(loaded)
			check(err)
			fields := probeRead[object](t, data)
			_, credential := fields["Credential"]
			_, modelID := fields["AAGUID"]
			return []any{credential || fields["credential"] != nil || fields["public_key"] != nil, modelID || fields["aaguid"] != nil, fields["credential_id"]}
		default:
			now := probeRead[int64](t, raw)
			key.Name, key.Created, key.AAGUID, key.Transports = new("My iPhone"), &now, new("aaguid-1"), models.PasskeyTransports{"internal"}
			store(key)
			changed, err := repo.UpdateCredential(ctx, 7, key.ID, key.Credential, []byte("updated"), now)
			check(err)
			if !changed {
				t.Fatal("missed credential update")
			}
			return projection()
		}
	case "pkRecord":
		if input == "unknown" {
			return found("nope")
		}
		// PHP seals in the repository. Go seals and opens in the calling
		// action, binding both the user handle and credential id.
		q := request{Server: f.Server}
		var result any
		check(q.withAccount(ctx, 7, "", func() error {
			c := webauthn.Credential{ID: []byte("cred-1"), PublicKey: []byte("COSE-PUBLIC-KEY")}
			key.ID = base64.RawURLEncoding.EncodeToString(c.ID)
			key.Name, key.AAGUID, key.Transports = new("My iPhone"), new("aaguid-x"), models.PasskeyTransports{"internal"}
			var err error
			key.Credential, err = q.sealCredential(&c, key.ID)
			if err != nil {
				return err
			}
			if input == "unreadable" {
				key.Credential = []byte("not-a-valid-ciphertext")
			}
			if ok, err := repo.Store(q.tx.ctx, key); err != nil || !ok {
				t.Fatal("store credential", err)
			}
			user, err := q.credentials()
			if err != nil {
				return err
			}
			if input == "unreadable" {
				result = len(user.credentials) != 0
				return nil
			}
			row, err := repo.FindByCredentialID(q.tx.ctx, key.ID)
			if err != nil {
				return err
			}
			stored := user.credentials[0]
			result = []any{string(stored.ID), row.UserID, bytes.Equal(stored.PublicKey, c.PublicKey), row.Transports, row.AAGUID, row.Name, !json.Valid(row.Credential) && !bytes.Contains(row.Credential, c.PublicKey)}
			return nil
		}))
		return result
	}
	t.Fatalf("unknown passkey observation %s", op)
	return nil
}

// Signed assertions exercise the actual counter checks and CAS write.
// The stale 5 following 6 must leave the winning counter in storage.
func replayPasskeyCounter(t *testing.T, args []json.RawMessage) any {
	t.Helper()
	f := setup(t, keyConfig)
	if len(args) == 3 {
		f.nowAt = time.Unix(probeRead[int64](t, args[2]), 0)
	}
	key, access, proof := keyAccount(t, f)
	key.counter = probeRead[uint32](t, args[0])
	if err := key.enroll(t, f, access, proof); err != nil {
		t.Fatal(err)
	}
	ctx := f.db.Context(t.Context())
	read := func() (uint32, *int64) {
		t.Helper()
		q := request{Server: f.Server}
		var count uint32
		var used *int64
		err := q.withAccount(ctx, 1, "", func() error {
			u, err := q.credentials()
			if err != nil {
				return err
			}
			count = u.credentials[0].Authenticator.SignCount
			rows, err := q.storedSummaries()
			if err == nil {
				used = rows[0].LastUsed
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return count, used
	}
	initial, before := read()
	for _, next := range probeRead[[]uint32](t, args[1]) {
		last := key.counter
		key.counter = next
		_, err := f.FinishPasskeyLogin(ctx, "client", key.assertion(t, f, ""))
		if next < last {
			requireRefusal(t, err, 422, "credential")
		} else if err != nil {
			t.Fatal(err)
		}
	}
	after, used := read()
	if len(args) == 2 {
		return after
	}
	if initial == 0 {
		return used
	}
	return []any{before, used}
}

// Exercise the provider's table on the same connection, or on its
// configured directory. Local link rows survive removal of native accounts.
func replayPasskeyPrune(t *testing.T, kind string) any {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var primary, admin *Server
	var owner int64
	ctx := t.Context()
	if kind == "missing" || kind == "single" {
		f := setup(t, nil)
		admin = f.Server
		ctx = f.db.Context(ctx)
		if kind == "missing" {
			_, err := db.Exec(ctx, "DROP TABLE lukk_credentials")
			check(err)
			report, err := admin.PruneWithReport(ctx, 1)
			check(err)
			return report.Passkeys
		}
		createHostTables(t, ctx)
		admin.cfg.Users = HostUsers[hostAdmin]{Namespace: "admins", Provider: auth.ModelUsers[hostAdmin]{}}
		check(model.Create(ctx, &hostAdmin{ID: 500, Name: "Admin", Email: "a@example.test", Password: "x"}))
		user := models.User{ProviderKey: new("admins:500"), Handle: secret(), Password: []byte{}}
		check(model.Create(ctx, &user))
		owner = user.ID
	} else {
		client, staff, _, _ := installedHostGuards(t)
		ctx = client.Context()
		primary, admin = From(ctx), staff
		var err error
		owner, err = admin.resolveSubject(ctx, "1")
		check(err)
	}
	store := func(uid int64, id string) {
		t.Helper()
		ok, err := admin.cfg.Passkeys.Store(admin.passkeyContext(ctx), models.Passkey{ID: id, UserID: uid, Credential: []byte("cose")})
		check(err)
		if !ok {
			t.Fatal("duplicate fixture credential")
		}
	}
	store(owner, "admin-cred")
	switch kind {
	case "single", "guard", "opaque":
		ghost := models.User{ProviderKey: new("admins:999999"), Handle: secret(), Password: []byte{}}
		check(model.Create(ctx, &ghost))
		store(ghost.ID, "ghost-cred")
		if kind == "opaque" {
			// A provider with no model or directory metadata.
			admin.cfg.Users = struct{ UserProvider }{admin.cfg.Users}
		}
	case "remote":
		directory, err := Connect("sqlite::memory:")
		check(err)
		defer directory.Close()
		remote := directory.Context(t.Context())
		createHostTables(t, remote)
		check(model.Create(remote, &hostAdmin{ID: 1, Email: "dir@example.test", Name: "Directory", Password: "x"}))
		provider := admin.cfg.Users.(HostUsers[hostAdmin])
		provider.Database = directory
		admin.cfg.Users = provider
		// The local table must not be used to judge this credential.
		_, err = db.Exec(ctx, "DROP TABLE host_admins")
		check(err)
	case "legacy":
		_, err := db.Exec(ctx, "UPDATE lukk_credentials SET guard_name=NULL")
		check(err)
	case "precolumn":
		_, err := db.Exec(ctx, "ALTER TABLE lukk_credentials DROP COLUMN guard_name")
		check(err)
	default:
		t.Fatalf("unexpected prune scenario %s", kind)
	}
	var total int64
	for _, s := range []*Server{primary, admin} {
		if s == nil {
			continue
		}
		report, err := s.PruneWithReport(ctx, 30)
		check(err)
		total += report.Passkeys
	}
	exists := func(id string) bool {
		n, err := db.Table("lukk_credentials").WhereEq("id", id).Count(ctx)
		check(err)
		return n > 0
	}
	switch kind {
	case "guard":
		return []bool{exists("admin-cred"), exists("ghost-cred")}
	case "opaque":
		n, err := db.Table("lukk_credentials").Count(ctx)
		check(err)
		return n
	default:
		return []any{total, exists("admin-cred")}
	}
}

// Two host account tables share subject "1". Invoke the registration
// store under each guard's live session without enabling extra HTTP routes.
func replayPasskeyRegistrations(t *testing.T) any {
	t.Helper()
	client, staff, userPair, adminPair := installedHostGuards(t)
	ctx := client.Context()
	api := From(ctx)
	user := request{Server: api, claims: api.verify(userPair.AccessToken)}
	admin := request{Server: staff, claims: staff.verify(adminPair.AccessToken)}
	store := func(q *request, value string) {
		t.Helper()
		if err := q.withAccount(ctx, 0, "1", func() error { return q.storeRegistration([]byte(value)) }); err != nil {
			t.Fatal(err)
		}
	}
	pull := func(q *request) string {
		t.Helper()
		var payload []byte
		if err := q.withAccount(ctx, 0, "1", func() error {
			c, err := q.pullRegistration()
			payload = c.payload
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return string(payload)
	}
	store(&admin, "ADMIN-CHALLENGE")
	store(&user, "USER-CHALLENGE")
	return []bool{pull(&user) == "USER-CHALLENGE", pull(&admin) == "ADMIN-CHALLENGE"}
}

func replayWebAuthn(t *testing.T, args []json.RawMessage) any {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	mode := probeRead[string](t, args[0])
	switch mode {
	case "config":
		c := testConfig()
		keyConfig(&c)
		c.RPID, c.Origins = probeRead[string](t, args[1]), probeRead[[]string](t, args[2])
		_, err := configure(c)
		return err != nil
	case "timeout":
		// Custom ceremony options use milliseconds, independently of the
		// command's whole-second TTL setting.
		var opts PasskeyAssertionOptions
		// A string in untyped input is not a valid integer setting. Check
		// the default emitted after rejecting it without parsing digits.
		if err := json.Unmarshal(args[1], &opts.Timeout); err != nil {
			var mismatch *json.UnmarshalTypeError
			if !errors.As(err, &mismatch) || mismatch.Value != "string" {
				t.Fatal(err)
			}
		}
		data, err := json.Marshal(opts)
		check(err)
		return probeRead[object](t, data)["timeout"]
	}
	f := setup(t, keyConfig)
	ctx := f.db.Context(t.Context())
	key, access, proof := keyAccount(t, f)
	store := func(id string) {
		t.Helper()
		ok, err := f.cfg.Passkeys.Store(ctx, models.Passkey{ID: id, UserID: 1, Credential: []byte("not a serialized credential")})
		check(err)
		if !ok {
			t.Fatal("duplicate credential")
		}
	}
	credentials := func() passkeyUser {
		t.Helper()
		q := request{Server: f.Server}
		var u passkeyUser
		check(q.withAccount(ctx, 1, "", func() error { var err error; u, err = q.credentials(); return err }))
		return u
	}
	refused := func(err error) bool {
		var e *AuthError
		return errors.As(err, &e) && e.StatusCode() == 422
	}
	switch mode {
	case "unreadable":
		store("cred")
		return credentials().hasVerifiedKey()
	case "exclude", "allow":
		for _, id := range probeRead[[]string](t, args[1]) {
			store(id)
		}
		if mode == "allow" {
			_, err := db.Exec(ctx, "UPDATE lukk_users SET password=? WHERE id=1", []byte{})
			check(err)
			opts, err := f.StartPasskeyConfirmation(ctx, "client", access)
			check(err)
			return []any{opts.Options.UserVerification, opts.Options.Allowed}
		}
		opts, err := f.StartPasskeyRegistration(ctx, access, proof)
		check(err)
		var algorithms []int
		for _, parameter := range opts.Parameters {
			algorithms = append(algorithms, int(parameter.Algorithm))
		}
		return []any{algorithms, opts.Excluded}
	case "wrongType", "mismatch":
		check(key.enroll(t, f, access, proof))
		// Supply responses with matching challenges but the wrong kind,
		// then the right kind with another challenge.
		attempt := func(registration, wrongType bool) bool {
			t.Helper()
			var challenge []byte
			var assertion PasskeyAssertion
			if registration {
				start, err := f.StartPasskeyRegistration(ctx, access, proof)
				check(err)
				challenge = start.Challenge
			} else {
				start, err := f.StartPasskeyLogin(ctx, "client")
				check(err)
				challenge = start.Options.Challenge
				assertion.CeremonyID = start.CeremonyID
			}
			signer := key
			if !wrongType {
				challenge[0] ^= 1
				if registration {
					// A duplicate credential must not explain this refusal.
					signer = authenticatorFor(t, key.handle, "new-key")
				}
			}
			wire := signer.wire(t, challenge, registration != wrongType)
			if registration {
				return refused(f.FinishPasskeyRegistration(ctx, access, proof, "desk", wire))
			}
			assertion.Credential = wire
			_, err := f.FinishPasskeyLogin(ctx, "client", assertion)
			return refused(err)
		}
		answers := []bool{attempt(true, true), attempt(false, true)}
		if mode == "mismatch" {
			answers = append(answers, attempt(true, false), attempt(false, false))
		}
		return answers
	case "origin":
		check(key.enroll(t, f, access, proof))
		bad := key.assertion(t, f, "")
		// Re-sign the unlisted origin so a broken signature cannot account for
		// the rejection. A second assertion exercises the listed origin.
		response := bad.Credential["response"].(object)
		decode := func(field string) []byte {
			data, err := base64.RawURLEncoding.DecodeString(response[field].(string))
			check(err)
			return data
		}
		client := probeRead[object](t, decode("clientDataJSON"))
		client["origin"] = probeRead[string](t, args[1])
		raw, err := json.Marshal(client)
		check(err)
		hash := sha256.Sum256(raw)
		signed := sha256.Sum256(append(decode("authenticatorData"), hash[:]...))
		sig, err := ecdsa.SignASN1(rand.Reader, key.key, signed[:])
		check(err)
		response["clientDataJSON"] = base64.RawURLEncoding.EncodeToString(raw)
		response["signature"] = base64.RawURLEncoding.EncodeToString(sig)
		_, denied := f.FinishPasskeyLogin(ctx, "client", bad)
		good, err := f.FinishPasskeyLogin(ctx, "client", key.assertion(t, f, ""))
		return []bool{refused(denied), err == nil && good.Pair != nil}
	case "regression":
		key.counter = probeRead[uint32](t, args[1])
		check(key.enroll(t, f, access, proof))
		u := credentials()
		key.counter = probeRead[uint32](t, args[2])
		// Test the underlying ceremony before Lukk applies its own policy.
		opts, session, err := f.wa.BeginDiscoverableLogin()
		check(err)
		data, err := json.Marshal(key.wire(t, opts.Response.Challenge, false))
		check(err)
		parsed, err := protocol.ParseCredentialRequestResponseBytes(data)
		check(err)
		verified, err := f.wa.ValidateDiscoverableLogin(func([]byte, []byte) (webauthn.User, error) { return u, nil }, *session, parsed)
		check(err)
		return verified.Authenticator.CloneWarning && parsed.Response.AuthenticatorData.Counter < probeRead[uint32](t, args[1])
	}
	t.Fatalf("unknown ceremony observation %s", mode)
	return nil
}
