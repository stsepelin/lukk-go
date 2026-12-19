//go:build integration && conformance

package lukk

import (
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/console"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/web"
)

type phpGuardBlock struct {
	Name, Path, Domain string
	Audience           []string
	Wildcard           bool
	Access             int64
}

func (b phpGuardBlock) config() Config {
	c := testConfig()
	c.Guard, c.Path, c.Domain = b.Name, b.Path, b.Domain
	c.Audience = strings.Join(b.Audience, ",")
	c.AccessTTL = b.Access
	c.WildcardDomain = b.Wildcard
	return c
}

func replayConfigCase(t *testing.T, op string, raw json.RawMessage) any {
	t.Helper()
	var p Package
	switch op {
	case "guardLockout":
		return replayGuardLockout(t, raw)
	case "guardSubject":
		return replayGuardSubject(t, raw)
	case "guardSecurity":
		return replayGuardSecurity(t, raw)
	case "guardActingAs":
		in := probeRead[struct {
			Guard, Subject string
			Abilities      Abilities
			Testing        bool
		}](t, raw)
		if in.Abilities != nil {
			if _, err := assumedScope(in.Abilities, in.Testing); err != nil {
				return nil
			}
		}
		s := &Server{cfg: Config{Guard: in.Guard}}
		req := s.ActingAs(web.NewRequest(httptest.NewRequest("GET", "/", nil)), Principal{Subject: in.Subject, Abilities: in.Abilities})
		user := requestPrincipal(req)
		values := []any{user.Guard, user.AuthIdentifier(), nil, nil, nil}
		if token := s.TokenForGuard(req, in.Guard); token != nil {
			values[2], values[3], values[4] = token.Claims.Subject, token.Claims.Scope, token.Claims.Pinned
		}
		return values
	case "guardNames":
		input := probeRead[[]json.RawMessage](t, raw)
		p.Default.Guard = probeRead[string](t, input[0])
		for _, name := range probeRead[[]string](t, input[1]) {
			p.Guards = append(p.Guards, Config{Guard: name})
		}
		return p.GuardNames()
	case "guardPolicy":
		input := probeRead[[2]*phpGuardBlock](t, raw)
		c := input[0].config()
		if input[1] != nil {
			child := input[1].config()
			if err := child.inheritGuard(c); err != nil {
				t.Fatal(err)
			}
			c = child
		}
		return []any{c.Guard, c.Path, c.Domain, c.AccessTTL}
	case "guardIsolation":
		blocks := probeRead[[]phpGuardBlock](t, raw)
		p.Default = blocks[0].config()
		for _, b := range blocks[1:] {
			p.Guards = append(p.Guards, b.config())
		}
	case "guardProvider":
		// One Go guard always uses a single provider. To exercise the same
		// source-identity constraint, request two bindings to one namespace.
		sources := probeRead[[2]phpProviderSource](t, raw)
		p.Default = testConfig()
		p.Default.Registration = false
		p.Default.Users = sources[0].provider(t)
		p.Guards = []Config{{Guard: "second", Path: "second/auth", Audience: "second", Users: sources[1].provider(t)}}
	default:
		t.Fatalf("unrecognized guard observation %q", op)
	}
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	cfg.Database.Connections = map[string]config.Connection{
		"pgsql":  {URL: "sqlite::memory:"},
		"tenant": {URL: "sqlite::memory:"},
	}
	app, err := laravel.New(laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{p}})
	if app != nil {
		app.Close()
	}
	if err == nil {
		return true
	}
	// A broken testbench or an unrelated boot failure cannot stand in for
	// a rejection of the provider, mount, guard name or token audience.
	reasons := []string{"audience", "overlapping routes", "duplicate guard", "guard name cannot be an integer"}
	if op == "guardProvider" {
		reasons = []string{"host namespace", "Laravel user provider is required"}
	}
	for _, reason := range reasons {
		if strings.Contains(err.Error(), reason) {
			return false
		}
	}
	t.Fatalf("unexpected %s boot failure: %v", op, err)
	return nil
}

type phpProviderSource struct{ Driver, Model, Table, Connection, Scope string }

// Distinct types model the two independent table-backed directories. Never
// map a raw table provider to an Eloquent model just because names match.
type phpUserTable struct{ hostMember }
type phpAdminTable struct{ hostAdmin }

func (s phpProviderSource) provider(t *testing.T) UserProvider {
	t.Helper()
	switch s.Driver {
	case "ldap":
		return HostUsers[hostMember]{Namespace: "directory", ProviderScope: s.Scope, Provider: auth.ModelUsers[hostMember]{}}
	case "eloquent":
		switch s.Model {
		case "Lukk\\Tests\\Fixtures\\User", "users":
			return HostUsers[hostMember]{Namespace: "users", Provider: auth.ModelUsers[hostMember]{}}
		case "Lukk\\Tests\\Fixtures\\Admin":
			return HostUsers[hostAdmin]{Namespace: "users", Provider: auth.ModelUsers[hostAdmin]{}}
		case "":
			return LaravelUsers{}
		}
	case "database":
		switch s.Table {
		case "users":
			return HostUsers[phpUserTable]{Namespace: "users", Provider: auth.ModelUsers[phpUserTable]{}, Connection: s.Connection}
		case "admins":
			return HostUsers[phpAdminTable]{Namespace: "users", Provider: auth.ModelUsers[phpAdminTable]{}, Connection: s.Connection}
		case "":
			return LaravelUsers{}
		}
	case "":
		return LaravelUsers{}
	}
	t.Fatal("unknown provider fixture")
	return nil
}

func replayGuardSecurity(t *testing.T, raw json.RawMessage) []int {
	t.Helper()
	type policy struct {
		Enabled                      *bool
		Attempts, Login, Account, IP int
	}
	limits := probeRead[[2]policy](t, raw)
	base := testConfig()
	admin := Config{Guard: "admin", Audience: "staff", Path: "admin/auth"}
	for i, c := range []*Config{&base, &admin} {
		in := limits[i]
		if in.Enabled != nil {
			if *in.Enabled {
				c.LockoutAttempts = in.Attempts
			} else {
				c.DisableLockout = true
			}
		}
		c.Limits = map[string]RateLimit{
			"login":   {Attempts: in.Login},
			"account": {Attempts: in.Account},
			"ip":      {Attempts: in.IP},
		}
	}
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	client := laraveltest.New(t, laravel.Options{Config: cfg, Drivers: []db.Driver{sqlite.Driver}, Packages: []laravel.Package{Package{Default: base, Guards: []Config{admin}}}}, laraveltest.RefreshDatabase)
	client.PostJSON("/auth/register", creds()).AssertOK()
	in := creds()
	in["password"] = "wrong"
	statuses := make([]int, 3)
	for i := range statuses {
		statuses[i] = client.PostJSON("/admin/auth/login", in).Status
	}
	return statuses
}

// Compare provider dispatch, including lookups skipped before any SQL and
// propagation of an actual provider storage failure.
func replayGuardSubject(t *testing.T, raw json.RawMessage) any {
	t.Helper()
	input := probeRead[[2]string](t, raw)
	n := 0
	d := failureDatabase(t, func(query string, _ []driver.NamedValue) error {
		if strings.HasPrefix(strings.ToLower(query), "select") {
			n++
			if input[0] == "error" {
				return errInjectedIO
			}
		}
		return nil
	})
	c := testConfig()
	if input[0] == "opaque" {
		c.Users = SubjectUsers{}
	}
	s, err := NewWithDatabase(d, c)
	if err != nil {
		t.Fatal(err)
	}
	q := request{Server: s}
	found := false
	err = q.withTransaction(t.Context(), func() error {
		a, e := bySubject(q.tx, input[1])
		found = a != nil
		return e
	})
	if errors.Is(err, errInjectedIO) {
		return "provider-error"
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	return []any{found, n}
}

func replayGuardLockout(t *testing.T, raw json.RawMessage) any {
	t.Helper()
	args := probeRead[[]json.RawMessage](t, raw)
	str := func(i int) string { return probeRead[string](t, args[i]) }
	f := setup(t, func(c *Config) {
		if str(0) == "release" && str(2) == "two_factor" {
			c.Users = SubjectUsers{Generate: func() string { return str(1) }}
		}
		if str(0) == "failure" {
			c.Guard = str(2)
			c.LockoutAttempts = probeRead[int](t, args[4])
		}
	})
	ctx := f.db.Context(t.Context())
	run := func(argv ...string) bool {
		return RunCommand(ctx, f.Server, argv, console.New(nil, io.Discard, io.Discard)) == nil
	}
	exec := func(query string, values ...any) {
		if _, err := f.db.Exec(ctx, query, values...); err != nil {
			t.Fatal(err)
		}
	}
	switch str(0) {
	case "summaries":
		names := probeRead[[]string](t, args[1])
		f.register(t)
		exec("INSERT INTO lukk_lockouts(user_id,purpose,attempts,first_failed,last_failed) VALUES(1,'confirm',1,?,?)", f.nowAt.Unix(), f.nowAt.Unix())
		if !probeRead[bool](t, args[2]) {
			exec("DROP TABLE lukk_lockouts")
		}
		var uid int64
		for _, name := range names {
			if name != "" {
				var err error
				uid, err = f.resolveSubject(ctx, name)
				if err != nil {
					t.Fatal(err)
				}
			}
		}
		rows, err := (DatabaseLockouts{}).Summaries(ctx, "api", uid, nil)
		if err != nil {
			t.Fatal(err)
		}
		return len(rows)
	case "prune":
		exec("DROP TABLE lukk_lockouts")
		exec("DROP TABLE lukk_identifier_locks")
		return run("lukk:prune")
	case "release":
		if str(2) == "two_factor" {
			f.register(t)
			exec("INSERT INTO lukk_lockouts(user_id,purpose,attempts,first_failed,last_failed) VALUES(1,'two_factor',1,?,?)", f.nowAt.Unix(), f.nowAt.Unix())
		}
		ok := run("lukk:release", str(1), "--purpose="+str(2))
		if str(2) == "two_factor" {
			count, err := db.Table("lukk_lockouts").Count(ctx)
			if err != nil || count != 0 {
				t.Fatal("operator failed to clear the original counter", err)
			}
		}
		return ok
	case "failure":
		q := request{Server: f.Server}
		key := q.identifierSubject("idn:" + str(1) + "@y.com")
		// Recreate the state visible after the competing commit. Go's
		// transaction boundaries differ from PHP's ensureRow sequence.
		if prior := probeRead[int](t, args[3]); prior > 0 {
			exec("INSERT INTO lukk_identifier_locks(subject,guard_name,attempts,first_failed,last_failed) VALUES(?,?,?,?,?)", key.IdentifierDigest, key.Guard, prior, f.nowAt.Unix(), f.nowAt.Unix())
		}
		attempts := 0
		err := q.withTransaction(ctx, func() error {
			row, err := q.cfg.Lockouts.Lock(q.tx.ctx, key, q.now)
			if err != nil {
				return err
			}
			if err = q.recordFailure(key, row, Event{Kind: AccountLocked, Purpose: "login"}); err != nil {
				return err
			}
			saved, err := q.cfg.Lockouts.Find(q.tx.ctx, key)
			attempts = saved.Attempts
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		var guard string
		var persisted int
		var first *int64
		if err = f.db.QueryRowContext(ctx, "SELECT guard_name,attempts,first_failed FROM lukk_identifier_locks WHERE subject=?", key.IdentifierDigest).Scan(&guard, &persisted, &first); err != nil {
			t.Fatal(err)
		}
		return []any{attempts, persisted, guard == key.Guard, first != nil}
	}
	t.Fatal("unknown lockout observation")
	return nil
}
