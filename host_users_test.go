//go:build integration

package lukk

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"io"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/stsepelin/lukk-go/models"
	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/console"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
)

type hostMember struct {
	ID                    int64
	Name, Email, Password string
	EmailVerifiedAt       *time.Time
}

func (hostMember) TableName() string              { return "host_members" }
func (u hostMember) AuthIdentifier() string       { return strconv.FormatInt(u.ID, 10) }
func (u hostMember) AuthPassword() string         { return u.Password }
func (hostMember) AuthRememberToken() string      { return "" }
func (u hostMember) HasVerifiedEmail() bool       { return u.EmailVerifiedAt != nil }
func (u hostMember) EmailForVerification() string { return u.Email }

// The second provider deliberately has no MustVerifyEmail contract.
type hostAdmin hostMember

func (hostAdmin) TableName() string         { return "host_admins" }
func (u hostAdmin) AuthIdentifier() string  { return strconv.FormatInt(u.ID, 10) }
func (u hostAdmin) AuthPassword() string    { return u.Password }
func (hostAdmin) AuthRememberToken() string { return "" }

type adminProvider struct {
	auth.ModelUsers[hostAdmin]
	suspended bool
}

func (p *adminProvider) Find(ctx context.Context, id string) (*hostAdmin, error) {
	if p.suspended {
		return nil, nil
	}
	return p.ModelUsers.Find(ctx, id)
}

func TestHostAccounts(t *testing.T) {
	f := setup(t, nil)
	f.register(t) // A local account also has subject 1 and the same email address.
	checkHostedAccounts(t, f.db)
}

// Two guards using the same account store share factors and account erasure.
// Challenges and session histories still belong to the issuing guard.
func TestSharedHostAccount(t *testing.T) {
	t.Parallel()
	f := setup(t, func(c *Config) {
		keyConfig(c)
		c.Users = memberUsers()
	})
	ctx := f.db.Context(t.Context())
	createHostTables(t, ctx)
	key, access, proof := keyAccount(t, f)
	if err := key.enroll(t, f, access, proof); err != nil {
		t.Fatal(err)
	}
	cfg := f.cfg
	cfg.Guard, cfg.Audience = "mobile", "mobile"
	s, err := NewWithDatabase(f.db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	mobile := serveFixture(t, s)
	login := key.assertion(t, mobile, "")
	_, err = f.FinishPasskeyLogin(ctx, "client", login)
	requireRefusal(t, err, 422, "credential")
	result, err := mobile.FinishPasskeyLogin(ctx, "client", login)
	if err != nil || result.Pair == nil {
		t.Fatal("shared credential or mobile challenge lost", err)
	}
	primary, err := f.ExportAccount(ctx, "1")
	if err != nil {
		t.Fatal(err)
	}
	secondary, err := mobile.ExportAccount(ctx, "1")
	if err != nil {
		t.Fatal(err)
	}
	a, b := primary["sessions"].([]object), secondary["sessions"].([]object)
	if len(a) != 1 || len(b) != 1 || a[0]["session"] == b[0]["session"] {
		t.Fatal("shared account exposed another guard's sessions")
	}
	if err = mobile.DeleteAccount(ctx, "1"); err != nil {
		t.Fatal(err)
	}
	f.call(t, 401, "GET", "/user", nil, access, "")
	mobile.call(t, 401, "GET", "/user", nil, result.Pair.AccessToken, "")
	if _, err = f.ExportAccount(ctx, "1"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("shared account survived deletion", err)
	}
}

func createHostTables(t *testing.T, ctx context.Context) {
	t.Helper()
	d := db.From(ctx)
	for _, table := range []string{"host_members", "host_admins"} {
		if err := d.Schema().Create(ctx, table, func(b *db.Blueprint) {
			b.ID()
			b.String("name")
			b.String("email").Unique()
			b.String("password")
			b.Timestamp("email_verified_at").Nullable()
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func memberUsers() HostUsers[hostMember] {
	return HostUsers[hostMember]{
		Namespace: "members", Provider: auth.ModelUsers[hostMember]{},
		Profile: func(u hostMember) HostProfile { return HostProfile{Name: u.Name} },
		New: func(_ context.Context, u models.User, _ object) (hostMember, error) {
			return hostMember{Name: u.Name, Email: *u.Email, Password: string(u.Password)}, nil
		},
	}
}

func checkHostedAccounts(t *testing.T, d *db.DB) {
	t.Helper()
	ctx := d.Context(t.Context())
	createHostTables(t, ctx)
	members := memberUsers()
	var link string
	c := testConfig()
	keyConfig(&c)
	c.LockoutAttempts = 5
	c.Users, c.Guard = members, "members"
	c.EmailVerification, c.BlockUnverified, c.PasswordReset = true, true, true
	c.AuthURL, c.URLKey, c.ResetURL = "https://test.example/auth", secret(), "https://test.example/reset"
	c.Notify = func(_ context.Context, _, _, value string) error { link = value; return nil }
	s, err := NewWithDatabase(d, c)
	if err != nil {
		t.Fatal(err)
	}
	f := serveFixture(t, s)
	const email = "user@example.com"
	in := Registration{Name: "Member", Email: email, Password: "password", PasswordConfirmation: "password"}
	result, err := s.Register(ctx, "caller", in)
	if err != nil || !result.RequiresVerification || result.Pair != nil {
		t.Fatal("registration", err)
	}
	f.call(t, 422, "POST", "/auth/register", creds(), "", "")
	f.call(t, 403, "POST", "/auth/login", creds(), "", "")
	signed, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = s.VerifyEmail(ctx, "caller", signed); err != nil {
			t.Fatal("verification", err)
		}
	}
	member, err := model.Find[hostMember](ctx, 1)
	if err != nil || !member.HasVerifiedEmail() {
		t.Fatal("native verification", err)
	}
	access := f.call(t, 200, "POST", "/auth/login", creds(), "", "")["access_token"].(string)
	memberID, err := members.ResolveSubject(ctx, "1")
	if err != nil {
		t.Fatal(err)
	}
	if err = s.ChangePassword(ctx, "caller", access, PasswordChange{"password", "new-secret", "new-secret"}); err != nil {
		t.Fatal(err)
	}
	f.call(t, 422, "POST", "/auth/login", creds(), "", "")
	if _, err = s.Attempt(ctx, "caller", email, "new-secret"); err != nil {
		t.Fatal("changed password", err)
	}
	if err = s.SendResetLink(ctx, "caller", email); err != nil {
		t.Fatal(err)
	}
	reset, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.ResetPassword(ctx, "caller", PasswordReset{email, reset.Query().Get("token"), "after-reset", "after-reset"}); err != nil {
		t.Fatal(err)
	}
	login, err := s.Attempt(ctx, "caller", email, "after-reset")
	if err != nil || login.Pair == nil {
		t.Fatal("reset password", err)
	}

	provider := &adminProvider{}
	admins := HostUsers[hostAdmin]{
		Namespace: "admins", Provider: provider,
		Profile: func(u hostAdmin) HostProfile { return HostProfile{Name: u.Name, Email: u.Email} },
	}
	c.Users, c.Guard, c.Audience, c.Registration = admins, "admin", "staff", false
	staff, err := NewWithDatabase(d, c)
	if err != nil {
		t.Fatal(err)
	}
	admin := serveFixture(t, staff)
	hash, err := s.hasher().Make("admin-secret")
	if err != nil {
		t.Fatal(err)
	}
	row := hostAdmin{Name: "Admin", Email: email, Password: hash}
	if err = model.Create(ctx, &row); err != nil {
		t.Fatal(err)
	}
	// Two callers provisioning an existing native account must get one state row.
	type outcome struct {
		id  int64
		err error
	}
	ready := make(chan outcome, 2)
	for range 2 {
		go func() { id, err := admins.Link(ctx, "1"); ready <- outcome{id, err} }()
	}
	first, second := <-ready, <-ready
	if first.err != nil || second.err != nil || first.id != second.id || first.id == memberID {
		t.Fatal("link", first, second)
	}
	for _, id := range []int64{memberID, first.id} {
		state, err := model.Find[models.User](ctx, id)
		if err != nil || state.Email != nil || len(state.Password) != 0 || state.Handle == "" {
			t.Fatal("host credentials copied", err)
		}
		if _, err = (DatabaseUsers{}).FindByID(ctx, id); !errors.Is(err, sql.ErrNoRows) {
			t.Fatal("local provider accepted host account", err)
		}
	}
	if _, err = staff.StartSession(ctx, memberID, nil); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("wrong namespace", err)
	}
	admin.call(t, 401, "GET", "/user", nil, login.Pair.AccessToken, "")
	admin.call(t, 422, "POST", "/auth/login", object{"email": email, "password": "after-reset"}, "", "")
	token := admin.call(t, 200, "POST", "/auth/login", object{"email": email, "password": "admin-secret"}, "", "")["access_token"].(string)
	profile := admin.call(t, 200, "GET", "/user", nil, token, "")["data"].(object)
	if v, ok := profile["email_verified"]; !ok || v != nil || profile["id"] != float64(1) || profile["name"] != "Admin" || profile["email"] != email {
		t.Fatal("unexpected admin profile", profile)
	}
	userKey, adminKey := checkHostPasskeyOwnership(t, f, admin, login.Pair.AccessToken, token)
	checkHostPasskeyPruning(t, ctx, staff, admins, provider, userKey, adminKey)
	// An application failure must roll back both native deletion and cleanup.
	refuse := errors.New("host deletion refused")
	guarded := s.cfg
	guarded.Hooks.DeleteUserUsing = func(tx context.Context, p Principal) error {
		if !db.InTransaction(tx) || p.Subject != "1" || p.ID != memberID {
			return errors.New("wrong deletion context")
		}
		if err := model.Delete(tx, &member); err != nil {
			return err
		}
		return refuse
	}
	blocked, err := NewWithDatabase(d, guarded)
	if err != nil {
		t.Fatal(err)
	}
	if err = blocked.DeleteAccount(ctx, "1"); !errors.Is(err, refuse) {
		t.Fatal("failed hook", err)
	}
	if _, err = members.FindByID(ctx, memberID); err != nil {
		t.Fatal("rollback lost account", err)
	}
	checkHostExport(t, f, userKey, 1)
	f.call(t, 401, "GET", "/user", nil, login.Pair.AccessToken, "")
	if err = s.DeleteAccount(ctx, "1"); err != nil {
		t.Fatal(err)
	}
	if _, err = model.Find[hostMember](ctx, 1); !db.IsNotFound(err) {
		t.Fatal("native member survived deletion", err)
	}
	if _, err = members.ResolveSubject(ctx, "1"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("state survived deletion", err)
	}
	f.call(t, 401, "GET", "/user", nil, login.Pair.AccessToken, "")
	admin.call(t, 200, "GET", "/user", nil, token, "")
	if _, err = s.cfg.Passkeys.FindByCredentialID(ctx, base64.RawURLEncoding.EncodeToString(userKey.id)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("deleted member's credential survived", err)
	}
	checkHostExport(t, admin, adminKey, 2)
	if result, err := admin.FinishPasskeyLogin(ctx, "client", adminKey.assertion(t, admin, "")); err != nil || result.Pair == nil {
		t.Fatal("member deletion broke admin passkey login", err)
	}
	provider.suspended = true
	admin.call(t, 401, "GET", "/user", nil, token, "")
}

func TestHostProviderConfiguration(t *testing.T) {
	c := testConfig()
	users := HostUsers[hostMember]{Namespace: "members", Provider: auth.ModelUsers[hostMember]{}}
	c.Users = users
	if _, err := configure(c); err == nil {
		t.Fatal("registration enabled without a model constructor")
	}
	c.Registration = false
	if _, err := configure(c); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []HostUsers[hostMember]{
		{Namespace: "members"},
		{Provider: users.Provider},
		{Namespace: "members:1", Provider: users.Provider},
	} {
		c.Users = invalid
		if _, err := configure(c); err == nil {
			t.Fatal("invalid provider accepted")
		}
	}
	c.Users = users
	c.Hooks.RegisterUsing = func(context.Context, *models.User, object) error { return nil }
	if _, err := configure(c); err == nil {
		t.Fatal("conflicting registration hooks accepted")
	}
}

// Two real host providers both own public subject "1" and the same email.
func installedHostGuards(t *testing.T) (*laraveltest.Client, *Server, TokenPair, TokenPair) {
	t.Helper()
	primary := testConfig()
	primary.Users = memberUsers()
	provider := &adminProvider{}
	admins := HostUsers[hostAdmin]{Namespace: "members", Provider: provider, Profile: func(u hostAdmin) HostProfile { return HostProfile{Name: u.Name, Email: u.Email} }}
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	options := func() laravel.Options {
		extra := Config{Guard: "admin", Path: "admin/auth", Audience: "staff", Users: admins, PasswordCost: 4, LoginTimebox: time.Millisecond, LockoutAttempts: 4}
		return laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: primary, Guards: []Config{extra}}}}
	}
	app, err := laravel.New(options())
	if app != nil {
		defer app.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "host namespace") {
		t.Fatal("shared namespace for unrelated models", err)
	}
	admins.Namespace = "admins"
	client := laraveltest.New(t, options(), laraveltest.RefreshDatabase)
	ctx := client.Context()
	createHostTables(t, ctx)
	user := client.PostJSON("/auth/register", creds()).AssertOK().JSON[TokenPair]()
	client.PostJSON("/admin/auth/login", creds()).AssertStatus(422)
	staff, err := Guard(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	hash, err := staff.hasher().Make("another-password")
	if err != nil {
		t.Fatal(err)
	}
	row := hostAdmin{Name: "Admin", Email: "user@example.com", Password: hash}
	if err = model.Create(ctx, &row); err != nil {
		t.Fatal(err)
	}
	login := object{"email": row.Email, "password": "another-password"}
	pair := client.PostJSON("/admin/auth/login", login).AssertOK().JSON[TokenPair]()
	return client, staff, user, pair
}

func TestInstalledHostGuards(t *testing.T) {
	client, staff, user, pair := installedHostGuards(t)
	ctx := client.Context()
	client.WithToken(user.AccessToken).PostJSON("/admin/auth/session/claim", object{}).AssertStatus(401)
	client.WithToken(pair.AccessToken).PostJSON("/admin/auth/session/claim", object{}).AssertStatus(204)
	p, err := staff.ClaimSession(ctx, pair.AccessToken)
	if err != nil || p == nil || p.Subject != "1" || p.Name != "Admin" {
		t.Fatal("native subject not resolved", err)
	}
	before, err := From(ctx).ExportAccount(ctx, "1")
	if err != nil {
		t.Fatal(err)
	}
	sessions := before["sessions"].([]object)
	if len(sessions) != 1 || sessions[0]["session"] == p.FamilyID {
		t.Fatal("export included another guard's sessions")
	}
	if err = From(ctx).DeleteAccount(ctx, "1"); err != nil {
		t.Fatal(err)
	}
	client.PostJSON("/admin/auth/refresh", object{"refresh_token": pair.RefreshToken}).AssertOK()
}

// Both host tables contain subject 1 with the same email, RP and encryption
// key. Only the account namespace distinguishes these credential owners.
func checkHostPasskeyOwnership(t *testing.T, member, admin *fixture, access, staffAccess string) (*testAuthenticator, *testAuthenticator) {
	t.Helper()
	ctx := t.Context()
	begin := func(f *fixture, token, password string, failures int) (string, *PasskeyCreationOptions) {
		t.Helper()
		proof, err := f.ConfirmPassword(ctx, "client", token, password)
		if err != nil {
			t.Fatal(err)
		}
		for range failures {
			_, err = f.ConfirmPassword(ctx, "client", token, "wrong")
			requireRefusal(t, err, 422, "password")
		}
		options, err := f.StartPasskeyRegistration(ctx, token, proof)
		if err != nil {
			t.Fatal(err)
		}
		return proof, options
	}
	// Leave both registrations outstanding, then finish the older one first.
	staffProof, staffOptions := begin(admin, staffAccess, "admin-secret", 2)
	proof, options := begin(member, access, "after-reset", 1)
	userKey := authenticatorFor(t, options.User.ID.(protocol.URLEncodedBase64), "member-key")
	adminKey := authenticatorFor(t, staffOptions.User.ID.(protocol.URLEncodedBase64), "staff-key")
	if bytes.Equal(userKey.handle, adminKey.handle) {
		t.Fatal("colliding host subjects received the same WebAuthn handle")
	}
	if err := admin.FinishPasskeyRegistration(ctx, staffAccess, staffProof, "Admin", adminKey.wire(t, staffOptions.Challenge, true)); err != nil {
		t.Fatal("admin registration overwritten", err)
	}
	if err := member.FinishPasskeyRegistration(ctx, access, proof, "Member", userKey.wire(t, options.Challenge, true)); err != nil {
		t.Fatal("member registration overwritten", err)
	}
	// Credential IDs are globally unique but only the owning account may
	// list, assert or delete one. A collision is a normal validation error.
	listed, err := member.ListPasskeys(ctx, access)
	if err != nil || len(listed) != 1 || listed[0].ID != base64.RawURLEncoding.EncodeToString(userKey.id) {
		t.Fatal("member saw the wrong passkeys", err)
	}
	_, err = member.FinishPasskeyLogin(ctx, "client", adminKey.assertion(t, member, ""))
	requireRefusal(t, err, 422, "credential")
	retry, err := member.StartPasskeyRegistration(ctx, access, proof)
	if err != nil || len(retry.Excluded) != 1 || !bytes.Equal(retry.Excluded[0].CredentialID, userKey.id) {
		t.Fatal("registration disclosed another provider's credential ID", err)
	}
	err = member.FinishPasskeyRegistration(ctx, access, proof, "Duplicate", adminKey.wire(t, retry.Challenge, true))
	requireRefusal(t, err, 422, "credential")
	if err = member.DeletePasskey(ctx, access, proof, base64.RawURLEncoding.EncodeToString(adminKey.id)); err != nil {
		t.Fatal("deleting an unknown credential should be a no-op", err)
	}
	checkHostExport(t, member, userKey, 1)
	checkHostExport(t, admin, adminKey, 2)
	return userKey, adminKey
}

func checkHostExport(t *testing.T, f *fixture, key *testAuthenticator, attempts int) {
	t.Helper()
	data, err := f.ExportAccount(t.Context(), "1")
	if err != nil {
		t.Fatal(err)
	}
	keys := data["passkeys"].([]object)
	if len(keys) != 1 || keys[0]["credential_id"] != base64.RawURLEncoding.EncodeToString(key.id) {
		t.Fatalf("%s exported the wrong passkeys: %v", f.GuardName(), keys)
	}
	locks := data["lockouts"].([]object)
	if len(locks) != 1 || locks[0]["purpose"] != "confirm" || locks[0]["attempts"] != attempts {
		t.Fatalf("%s exported the wrong lockouts: %v", f.GuardName(), locks)
	}
}

// An external account deletion leaves a valid local link. An ineligible but
// existing account must keep its passkeys even when its provider hides it.
func checkHostPasskeyPruning(t *testing.T, ctx context.Context, staff *Server, admins HostUsers[hostAdmin], provider *adminProvider, userKey, adminKey *testAuthenticator) {
	t.Helper()
	missing := hostAdmin{Name: "Gone", Email: "gone@example.com", Password: "unused"}
	if err := model.Create(ctx, &missing); err != nil {
		t.Fatal(err)
	}
	id, err := admins.Link(ctx, missing.AuthIdentifier())
	if err != nil {
		t.Fatal(err)
	}
	keys := staff.cfg.Passkeys
	for _, credential := range []string{"gone-key", "gone-key-2"} {
		ok, err := keys.Store(ctx, models.Passkey{ID: credential, UserID: id, Created: new(int64(1)), Credential: []byte("sealed")})
		if err != nil || !ok {
			t.Fatal("failed to seed passkey", err)
		}
	}
	if err := model.Delete(ctx, &missing); err != nil {
		t.Fatal(err)
	}
	provider.suspended = true
	defer func() { provider.suspended = false }()
	var out bytes.Buffer
	if err := RunCommand(ctx, staff, []string{"lukk:prune"}, console.New(nil, &out, io.Discard)); err != nil || !strings.Contains(out.String(), "Pruned 2 orphaned passkey(s).") {
		t.Fatal("failed to prune host passkeys", err, out.String())
	}
	for _, key := range []*testAuthenticator{adminKey, userKey} {
		if _, err := keys.FindByCredentialID(ctx, base64.RawURLEncoding.EncodeToString(key.id)); err != nil {
			t.Fatal("live credential lost", err)
		}
	}
	for _, key := range []string{"gone-key", "gone-key-2"} {
		if _, err := keys.FindByCredentialID(ctx, key); !errors.Is(err, sql.ErrNoRows) {
			t.Fatal("orphaned credential survived", err)
		}
	}
}

// This adapter deliberately does not implement auth.EmailVerifier. Its
// identity, eligibility and password writes can change between lookups.
type memberDirectory struct {
	auth.Users[hostMember]
	findErr, loginErr, writeErr error
	login                       *hostMember
}

func (d *memberDirectory) Find(ctx context.Context, id string) (*hostMember, error) {
	if d.findErr != nil {
		return nil, d.findErr
	}
	return d.Users.Find(ctx, id)
}
func (d *memberDirectory) FindForLogin(ctx context.Context, value string) (*hostMember, error) {
	if d.login != nil || d.loginErr != nil {
		return d.login, d.loginErr
	}
	return d.Users.FindForLogin(ctx, value)
}
func (d *memberDirectory) UpdatePassword(context.Context, *hostMember, string) error {
	return d.writeErr
}

func TestHostMemberLinkBoundaries(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	f.register(t)
	h := memberUsers()
	ctx := f.db.Context(t.Context())
	if _, err := h.Subject(ctx, 1); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("local identity resolved as a host", err)
	}
	if _, err := h.FindByID(ctx, 1); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("loaded an unlinked local identity", err)
	}
	if _, err := h.FindByID(ctx, 99); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("missing local identity", err)
	}
	if _, err := h.ResolveSubject(ctx, "bad/id"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("resolved invalid subject", err)
	}
	if _, err := h.Link(ctx, "bad/id"); err == nil || err.Error() != "invalid host identity" {
		t.Fatal("linked invalid subject")
	}
	if _, err := h.Link(ctx, "1"); err == nil || errors.Is(err, sql.ErrNoRows) {
		t.Fatal("lost host lookup failure", err)
	}
	bad := models.User{Name: "malformed", ProviderKey: new(h.Namespace + ":bad/id"), Handle: secret(), Password: []byte{}}
	if err := model.Create(ctx, &bad); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Subject(ctx, bad.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("resolved malformed host subject", err)
	}
	if _, err := h.FindByID(ctx, bad.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("loaded malformed host subject", err)
	}
	other := models.User{ProviderKey: new("other:1"), Handle: secret(), Password: []byte{}}
	if err := model.Create(ctx, &other); err != nil {
		t.Fatal(err)
	}
	if _, err := h.FindByID(ctx, other.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("found another namespace", err)
	}
	createHostTables(t, ctx)
	if _, err := h.Link(ctx, "1"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("linked nonexistent host", err)
	}
	member := hostMember{Name: "User", Email: "a@example.com", Password: "old"}
	if err := model.Create(ctx, &member); err != nil {
		t.Fatal(err)
	}
	id, err := h.Link(ctx, "1")
	if err != nil {
		t.Fatal(err)
	}
	if again, err := h.Link(ctx, "1"); err != nil || again != id {
		t.Fatal("link is not stable", err)
	}
	if _, err := h.insert(ctx, "bad/id"); err == nil {
		t.Fatal("inserted an invalid subject")
	}
	if _, err := h.insert(ctx, "1"); !db.IsUniqueViolation(err) {
		t.Fatal("duplicate link did not fail", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := h.FindByID(cancelled, id); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	directory := &memberDirectory{Users: h.Provider}
	h.Provider = directory
	unavailable := errors.New("directory unavailable")
	directory.loginErr = unavailable
	if _, err := h.FindByIdentifier(ctx, "email", member.Email); !errors.Is(err, unavailable) {
		t.Fatal(err)
	}
	directory.loginErr = nil
	stale := member
	stale.Password = "prior password"
	directory.login = &stale
	if _, err := h.FindByIdentifier(ctx, "email", member.Email); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("accepted stale password", err)
	}
	// A different unique constraint can fail during the optimistic insert.
	// The provider must not return an ID unless that exact subject won.
	if _, err := db.Exec(ctx, "CREATE UNIQUE INDEX one_native_link ON lukk_users(name) WHERE provider_key LIKE 'members:%'"); err != nil {
		t.Fatal(err)
	}
	stale.ID = 2
	if _, err := h.FindByIdentifier(ctx, "email", member.Email); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("unexpected link after conflict", err)
	}
	if err := model.Delete(ctx, &member); err != nil {
		t.Fatal(err)
	}
	if _, err := h.FindByID(ctx, id); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("deleted host authenticated", err)
	}
	err = db.Transaction(ctx, func(tx context.Context) error { _, err := h.FindByID(tx, id); return err })
	if !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("deleted host authenticated under lock", err)
	}
}

func TestHostMemberWritesRecheckIdentity(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	ctx := f.db.Context(t.Context())
	h := memberUsers()
	directory := &memberDirectory{Users: h.Provider}
	h.Provider = directory
	if err := h.validateHost(Config{EmailVerification: true}); err == nil {
		t.Fatal("accepted provider without email verification")
	}
	if err := h.deleteHost(ctx, "1"); err == nil {
		t.Fatal("ignored failed delete lookup")
	}
	if err := h.verifyHost(ctx, "1", "a@example.com"); err == nil {
		t.Fatal("ignored failed verification lookup")
	}
	if err := h.UpdatePassword(ctx, &models.User{ID: 99}, "new"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	if err := db.Transaction(ctx, func(tx context.Context) error { _, err := h.host(tx, "1"); return err }); err == nil || errors.Is(err, sql.ErrNoRows) {
		t.Fatal("missing host table treated as unknown account", err)
	}
	createHostTables(t, ctx)
	member := hostMember{Name: "User", Email: "a@example.com", Password: "old"}
	if err := model.Create(ctx, &member); err != nil {
		t.Fatal(err)
	}
	id, err := h.Link(ctx, "1")
	if err != nil {
		t.Fatal(err)
	}
	state, err := h.FindByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if err = h.verifyHost(ctx, "1", "former@example.com"); err == nil || !strings.Contains(err.Error(), "email changed") {
		t.Fatal(err)
	}
	if err = h.verifyHost(ctx, "1", member.Email); err == nil || !strings.Contains(err.Error(), "EmailVerifier") {
		t.Fatal(err)
	}
	offline := errors.New("directory offline")
	directory.findErr = offline
	err = db.Transaction(ctx, func(tx context.Context) error { return h.UpdatePassword(tx, &state, "new") })
	if !errors.Is(err, offline) {
		t.Fatal(err)
	}
	directory.findErr = nil
	stale := state
	stale.Password = []byte("former")
	if err = h.UpdatePassword(ctx, &stale, "new"); err == nil || !strings.Contains(err.Error(), "password changed") {
		t.Fatal(err)
	}
	directory.writeErr = offline
	if err = h.UpdatePassword(ctx, &state, "new"); !errors.Is(err, offline) {
		t.Fatal(err)
	}
	directory.writeErr = nil
	if err = h.UpdatePassword(ctx, &state, "new"); err == nil || !strings.Contains(err.Error(), "did not update") {
		t.Fatal(err)
	}
	if string(state.Password) != "old" {
		t.Fatal("failed write changed linked state")
	}
}

func TestHostMemberRegistrationRollback(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	ctx := f.db.Context(t.Context())
	createHostTables(t, ctx)
	h := memberUsers()
	directory := &memberDirectory{Users: h.Provider}
	h.Provider = directory
	prepared := models.User{Name: "User", Email: new("a@example.com"), Password: []byte("prepared")}
	offline := errors.New("native store offline")
	build := h.New
	for _, tc := range []struct {
		name      string
		configure func()
		want      string
	}{
		{"no creator", func() { h.New = nil }, "requires HostUsers.New"},
		{"creator error", func() {
			h.New = func(context.Context, models.User, object) (hostMember, error) { return hostMember{}, offline }
		}, offline.Error()},
		{"provider error", func() { directory.findErr = offline }, offline.Error()},
		{"wrong password", func() {
			h.New = func(ctx context.Context, u models.User, fields object) (hostMember, error) {
				m, err := build(ctx, u, fields)
				m.Password = "different"
				return m, err
			}
		}, "preserve the new account"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h.New = build
			directory.findErr = nil
			tc.configure()
			err := db.Transaction(ctx, func(tx context.Context) error { _, err := h.createHost(tx, prepared, nil); return err })
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatal(err)
			}
			if n, err := db.Table("host_members").Count(ctx); err != nil || n != 0 {
				t.Fatal("account committed after failed registration", n, err)
			}
		})
	}
}

func TestHostProviderSelection(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	ctx := f.db.Context(t.Context())
	h := memberUsers()
	unavailable := errors.New("directory unavailable")
	h.Provider = &memberDirectory{Users: h.Provider, findErr: unavailable}
	if err := h.validateHost(Config{}); err != nil {
		t.Fatal(err)
	}
	if err := h.validateHost(Config{EmailVerification: true}); err == nil {
		t.Fatal("missing verification provider accepted")
	}
	if _, err := h.host(ctx, "1"); !errors.Is(err, unavailable) {
		t.Fatal("unlocked lookup bypassed directory", err)
	}
	for _, key := range []string{"Members:1", "members:bad/id", "members:"} {
		if _, err := h.linkedSubject(key); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("accepted link %q", key)
		}
	}
	h.Namespace = "bad/name"
	if _, err := h.Link(ctx, "1"); err == nil || err.Error() != "invalid host identity" {
		t.Fatal("invalid namespace reached directory", err)
	}
	h.Namespace = "members"
	h.Provider = nil
	if _, err := h.Link(ctx, "1"); err == nil || err.Error() != "invalid host identity" {
		t.Fatal("missing provider", err)
	}
}

func TestIndependentLockoutTables(t *testing.T) {
	t.Parallel()
	f := setup(t, nil)
	ctx := f.db.Context(t.Context())
	if _, err := db.Exec(ctx, "DROP TABLE lukk_identifier_locks"); err != nil {
		t.Fatal(err)
	}
	for i, key := range []LockoutSubject{{UserID: 1}, {IdentifierDigest: []byte("digest")}} {
		if ok, err := key.published(ctx); err != nil || ok != (i == 0) {
			t.Fatal("wrong lockout table", key, ok, err)
		}
	}
}
