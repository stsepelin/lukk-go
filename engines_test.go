//go:build integration

package lukk

import (
	"os"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// These must be fresh, empty databases. Use mariadb:// for MariaDB's dialect.
func TestDatabaseEngines(t *testing.T) {
	for _, engine := range []string{"POSTGRES", "MYSQL", "MARIADB"} {
		t.Run(engine, func(t *testing.T) {
			t.Parallel()
			url := os.Getenv("LUKK_TEST_" + engine)
			if url == "" {
				t.Skip("run scripts/databases.sh")
			}
			d, err := Connect(url)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			beforeGuardErasure(t, d)
			denies := checkDatabaseDenylist(t, d)
			events := make(chan string, 1)
			s, err := NewWithDatabase(d, Config{Denylist: denies, Issuer: "test", Audience: "api", SigningKey: []byte(secret()), Registration: true, PasswordCost: 4, LockoutAttempts: 4, RateMultiplier: 10, LoginTimebox: time.Millisecond, OnReuse: func(fid string) { events <- fid }})
			if err != nil {
				t.Fatal(err)
			}
			f := serveFixture(t, s)
			checkConcurrentRefresh(t, f, events)
			checkGuardErasureUpgrade(t, d)
			checkCrossedLogout(t, f)
			checkLogoutSnapshot(t, f)
			checkPasskeyStorage(t, f)
			checkRegistrationConflict(t, f)
			checkGuardLockPruning(t, f)
			checkExternalLogoutRace(t, f, "fid")
			checkExternalLogoutRace(t, f, "jti")
			checkExternalConfirmation(t, f)
			f.call(t, 422, "POST", "/auth/register", creds(), "", "")
			wrong := creds()
			wrong["password"] = "wrong"
			f.call(t, 422, "POST", "/auth/login", wrong, "", "")
			access := f.call(t, 200, "POST", "/auth/login", creds(), "", "")["access_token"].(string)
			proof := f.call(t, 200, "POST", "/auth/confirm-password", creds(), access, "")["confirmation_token"].(string)
			f.call(t, 200, "GET", "/auth/account/export", nil, access, proof)
			f.call(t, 204, "DELETE", "/auth/account", nil, access, proof)
			f.call(t, 401, "GET", "/user", nil, access, "")
			sessionRaces(t, f)
			checkStoredSubjects(t, f)
			host := &hostUsers{}
			cfg := s.cfg
			cfg.Users = LaravelUsers{Provider: host}
			cfg.LockoutAttempts = 0
			server, err := NewWithDatabase(d, cfg)
			if err != nil {
				t.Fatal(err)
			}
			client := serveFixture(t, server)
			token := client.call(t, 200, "POST", "/auth/login", creds(), "", "")["access_token"].(string)
			checkLaravelUsers(t, client, host, token)
			cfg = s.cfg
			importConfig(&cfg)
			cfg.EncryptionKey = []byte(secret()[:32])
			imported, err := NewWithDatabase(d, cfg)
			if err != nil {
				t.Fatal(err)
			}
			checkPHPImport(t, serveFixture(t, imported))
			checkHostedAccounts(t, d)
			checkDirectoryAccounts(t, url)
			checkIdentifierRespellings(t, d)
			checkRegistrationIsolation(t, d)
			checkResetRevocationSnapshot(t, d)
			if err = prune(t.Context(), d, time.Now(), 30); err != nil {
				t.Fatal(err)
			}
			checkResetStore(t, d)
			checkOpaqueSessionMethods(t, d)
			checkDatabaseLockoutParity(t, d)
			checkAccountArtifactSchemas(t, d)
			checkAccountCounterSchemas(t, d)
		})
	}
}

// Even simultaneous requests can spend a co-issued bearer only once.
// Reuse the same number in both namespaces to catch key collisions.
func checkExternalLogoutRace(t *testing.T, f *fixture, claim string) {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub": "external", "iss": f.cfg.Issuer, "aud": f.cfg.Audience,
		claim: 4242, "exp": f.now().Unix() + 120,
	})
	token.Header["typ"] = "at+jwt"
	raw, err := token.SignedString(f.cfg.SigningKey)
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan bool, 4)
	for range cap(results) {
		go func() {
			<-start
			q := request{Server: f.Server, now: f.now().Unix()}
			spent, err := q.spendBearer(t.Context(), raw)
			if err != nil {
				t.Error(err)
			}
			results <- spent
		}()
	}
	close(start)
	wins := 0
	for range cap(results) {
		if <-results {
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("unmetered logouts = %d, want one", wins)
	}
	jti, fid := "4242", ""
	if claim == "fid" {
		jti, fid = "", "4242"
	}
	if denied, err := f.cfg.Denylist.Revoked(t.Context(), jti, fid); err != nil || !denied {
		t.Fatal("missing external denial", claim, err)
	}
}
