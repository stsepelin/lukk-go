//go:build integration

package lukk

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/db"
	"go.laravel.com/model"
	"go.laravel.com/web"
	"golang.org/x/crypto/bcrypt"
)

func TestLockoutContract(t *testing.T) {
	for _, existing := range []bool{false, true} {
		f := setup(t, func(c *Config) {
			c.LoginTimebox = time.Millisecond
			c.LockoutAttempts = 2
			c.ReleaseAfter = 45
			c.RateMultiplier = 10
		})
		if existing {
			f.register(t)
		}
		wrong := creds()
		wrong["password"] = "no"
		for range 2 {
			f.call(t, 422, "POST", "/auth/login", wrong, "", "")
		}
		f.nowAt = f.nowAt.Add(10 * time.Second)
		held := f.send("POST", "/auth/login", creds(), "", "")
		if held.Code != 423 || held.Header().Get("Retry-After") != "35" {
			t.Fatalf("held %d, retry %s", held.Code, held.Header().Get("Retry-After"))
		}
		f.nowAt = f.nowAt.Add(35 * time.Second)
		f.call(t, 423, "POST", "/auth/login", wrong, "", "")
		f.nowAt = f.nowAt.Add(time.Nanosecond)
		for range 2 {
			f.call(t, 422, "POST", "/auth/login", wrong, "", "")
		}
		if err := f.Release(t.Context(), "USER@example.com", "login"); err != nil {
			t.Fatal(err)
		}
		f.call(t, 422, "POST", "/auth/login", wrong, "", "")
	}
}

func TestErasureAndRollback(t *testing.T) {
	var events []EventKind
	f := setup(t, func(c *Config) {
		c.Hooks.OnEvent = func(_ context.Context, e Event) { events = append(events, e.Kind) }
	})
	access, refresh := f.register(t)
	proof := f.call(t, 200, "POST", "/auth/confirm-password", creds(), access, "")["confirmation_token"].(string)
	f.cfg.Hooks.DeleteUserUsing = func(ctx context.Context, p Principal) error { return errors.New("retention failure") }
	f.call(t, 500, "DELETE", "/auth/account", nil, access, proof)
	if slices.Contains(events, AccountDeleted) {
		t.Fatal("rollback announced as deletion")
	}
	f.call(t, 401, "GET", "/user", nil, access, "")
	f.call(t, 401, "POST", "/auth/refresh", object{"refresh_token": refresh}, "", "")
	access = f.call(t, 200, "POST", "/auth/login", creds(), "", "")["access_token"].(string)
	proof = f.call(t, 200, "POST", "/auth/confirm-password", creds(), access, "")["confirmation_token"].(string)
	f.cfg.Hooks.DeleteUserUsing = func(ctx context.Context, p Principal) error {
		_, err := db.Exec(ctx, "UPDATE lukk_users SET email='removed@example.test',name='' WHERE id=?", p.ID)
		return err
	}
	f.call(t, 204, "DELETE", "/auth/account", nil, access, proof)
	if !slices.Equal(events, []EventKind{AccountDeleting, AccountDeleting, AccountDeleted}) {
		t.Fatal(events)
	}
	f.call(t, 401, "POST", "/auth/refresh", object{"refresh_token": refresh}, "", "")
	f.call(t, 401, "GET", "/user", nil, access, "")
	access, _ = f.register(t)
	proof = f.call(t, 200, "POST", "/auth/confirm-password", creds(), access, "")["confirmation_token"].(string)
	f.cfg.Hooks.DeleteUserUsing = nil
	f.call(t, 204, "DELETE", "/auth/account", nil, access, proof)
	f.call(t, 401, "GET", "/user", nil, access, "")
}

func TestPasskeyCeremonyFailures(t *testing.T) {
	f := setup(t, func(c *Config) {
		c.RPID = "localhost"
		c.Origins = []string{"https://localhost"}
		c.UserVerification = "preferred"
		c.PasskeyTTL = 90
	})
	a, _ := f.register(t)
	proof := f.call(t, 200, "POST", "/auth/confirm-password", creds(), a, "")["confirmation_token"].(string)
	opts := f.call(t, 200, "POST", "/auth/passkeys/registration-options", nil, a, proof)
	if opts["timeout"] != float64(90000) {
		t.Fatal("incorrect passkey timeout")
	}
	for range 2 {
		f.call(t, 422, "POST", "/auth/passkeys", object{"credential": object{"id": "invalid"}}, a, proof)
	}
	f.call(t, 200, "GET", "/auth/passkeys", nil, a, "")
	f.call(t, 204, "DELETE", "/auth/passkeys/missing", nil, a, proof)
	f.call(t, 200, "POST", "/auth/confirm-passkey/options", nil, a, "")
	f.call(t, 422, "POST", "/auth/confirm-passkey", object{}, a, "")
	login := f.call(t, 200, "POST", "/auth/passkeys/login-options", nil, "", "")
	if login["options"].(object)["userVerification"] != "preferred" {
		t.Fatal("incorrect UV requirement")
	}
	payload := object{"ceremony_id": login["ceremony_id"], "credential": object{"id": "invalid"}}
	f.call(t, 422, "POST", "/auth/passkeys/login", payload, "", "")
	var n int
	if err := f.row(t.Context(), "SELECT count(*) FROM lukk_challenges WHERE kind IN ('registration','passkey')").Scan(&n); err != nil || n != 0 {
		t.Fatal("failed assertions must consume challenges", err)
	}
}

func TestEnrollmentAndRemoval(t *testing.T) {
	f := setup(t, func(c *Config) { c.TwoFactor = true; c.RecoveryCodes = 4; c.OTPIssuer = "Issuer" })
	a, _ := f.register(t)
	other, err := f.StartSession(t.Context(), 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	proof := f.call(t, 200, "POST", "/auth/confirm-password", creds(), a, "")["confirmation_token"].(string)
	f.call(t, 409, "POST", "/auth/two-factor/recovery-codes", nil, a, proof)
	f.call(t, 204, "DELETE", "/auth/two-factor", nil, a, proof)
	f.call(t, 200, "GET", "/user", nil, other.AccessToken, "")
	start := f.call(t, 200, "POST", "/auth/two-factor", nil, a, proof)
	uri, err := url.Parse(start["otpauth_uri"].(string))
	if err != nil || uri.Query().Get("issuer") != "Issuer" {
		t.Fatal("incorrect provisioning URI")
	}
	code, err := totp.GenerateCode(uri.Query().Get("secret"), f.nowAt)
	if err != nil {
		t.Fatal(err)
	}
	f.call(t, 204, "POST", "/auth/two-factor/confirm", object{"code": code}, a, proof)
	f.call(t, 409, "POST", "/auth/two-factor/confirm", object{"code": code}, a, proof)
	f.call(t, 409, "POST", "/auth/two-factor", nil, a, proof)
	f.call(t, 422, "POST", "/auth/confirm-password", creds(), a, "")
	codes := f.call(t, 200, "POST", "/auth/two-factor/recovery-codes", nil, a, proof)["recovery_codes"].([]any)
	if len(codes) != 4 || codes[0] == start["recovery_codes"].([]any)[0] {
		t.Fatal("recovery rotation")
	}
	f.call(t, 204, "DELETE", "/auth/two-factor", nil, a, proof)
	f.call(t, 401, "GET", "/user", nil, other.AccessToken, "")
	f.call(t, 200, "GET", "/user", nil, a, "")
}

func TestPreEnrolledRegistration(t *testing.T) {
	f := setup(t, func(c *Config) {
		c.TwoFactor = true
		c.Hooks.RegisterUsing = func(ctx context.Context, u *models.User, input object) error {
			now := time.Now().Unix()
			u.TOTP = []byte("sealed-seed")
			u.Confirmed = &now
			return model.Create(ctx, u)
		}
	})
	res := f.call(t, 200, "POST", "/auth/register", creds(), "", "")
	if res["two_factor"] != true || res["access_token"] != nil {
		t.Fatal("registration bypassed second factor")
	}
}

func TestPasswordBytesAndLegacyHash(t *testing.T) {
	f := setup(t, func(c *Config) { c.LoginTimebox = time.Millisecond })
	for _, pw := range []string{"short", strings.Repeat("x", 73), strings.Repeat("ä", 37), strings.Repeat("x", 8) + "\x00", strings.Repeat("㍍", 20)} {
		data := creds()
		data["password"] = pw
		data["password_confirmation"] = pw
		f.call(t, 422, "POST", "/auth/register", data, "", "")
	}
	a, _ := f.register(t)
	hash, err := bcrypt.GenerateFromPassword([]byte("Ｐassword"), 4)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.Exec(t.Context(), "UPDATE lukk_users SET password=? WHERE id=1", hash); err != nil {
		t.Fatal(err)
	}
	f.call(t, 200, "POST", "/auth/confirm-password", object{"password": "Ｐassword"}, a, "")
}

func TestGuardAndResponseExtension(t *testing.T) {
	f := setup(t, func(c *Config) {
		c.DisableAuthGates = true
		c.Hooks.ResponseUsing = func(_ *web.Request, op string, r *web.Response) *web.Response { return r.WithHeader("X-Operation", op) }
	})
	response := f.send("POST", "/auth/register", creds(), "", "")
	if response.Code != 200 || response.Header().Get("X-Operation") != "register" {
		t.Fatal("custom response")
	}
	pinned, err := f.StartSession(t.Context(), 1, []string{})
	if err != nil {
		t.Fatal(err)
	}
	proof := f.call(t, 200, "POST", "/auth/confirm-password", creds(), pinned.AccessToken, "")["confirmation_token"].(string)
	f.call(t, 403, "DELETE", "/auth/account", nil, pinned.AccessToken, proof)
	f.call(t, 204, "DELETE", "/auth/sessions/others", nil, pinned.AccessToken, "")
	if err = f.RevokeSessions(t.Context(), 1, ""); err != nil {
		t.Fatal(err)
	}
	if claims, err := f.Verify(t.Context(), pinned.AccessToken); claims != nil || err != nil {
		t.Fatal("revocation ignored", err)
	}
}

func TestPinnedClaimsAndAuthenticationMethods(t *testing.T) {
	f := setup(t, func(c *Config) { c.ClaimSeconds = 1 })
	f.register(t)
	opts := SessionOptions{Methods: []string{"pwd", "otp", "mfa"}, Abilities: []string{"orders.read"}, Claims: object{"pin": false, "scope": "*", "sub": "2"}}
	pair, err := f.StartSessionWith(t.Context(), 1, opts)
	if err != nil {
		t.Fatal(err)
	}
	f.nowAt = f.nowAt.Add(906 * time.Second)
	next := f.call(t, 200, "POST", "/auth/refresh", object{"refresh_token": pair.RefreshToken}, "", "")
	c := f.verify(next["access_token"].(string))
	if c == nil || !slices.Equal(c.AMR, opts.Methods) || !c.Pinned || c.Subject != "1" || c.Scope != "orders.read" || c.AuthTime != f.nowAt.Unix()-906 {
		t.Fatal("pinned grant or authentication changed")
	}
	opaque, err := f.StartSessionWith(t.Context(), 1, SessionOptions{Methods: []string{"pwd mfa"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := f.verify(opaque.AccessToken); got == nil || !slices.Equal(got.AMR, []string{"pwd mfa"}) {
		t.Fatal("one opaque method became multiple factors")
	}
}

func TestPasswordUpgradeAndPartialMatch(t *testing.T) {
	f := setup(t, func(c *Config) { c.PasswordCost = 5; c.LoginTimebox = time.Millisecond })
	a, _ := f.register(t)
	seed := func(value string, cost int) {
		t.Helper()
		hash, err := bcrypt.GenerateFromPassword([]byte(value), cost)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.db.Exec(t.Context(), "UPDATE lukk_users SET password=? WHERE id=1", hash); err != nil {
			t.Fatal(err)
		}
	}
	input := creds()
	for _, tc := range []struct {
		password   string
		cost, want int
	}{{"Ｐassword", 4, 5}, {"already-strong", 6, 6}} {
		seed(tc.password, tc.cost)
		input["password"] = tc.password
		f.call(t, 200, "POST", "/auth/login", input, "", "")
		var hash []byte
		if err := f.row(t.Context(), "SELECT password FROM lukk_users WHERE id=1").Scan(&hash); err != nil {
			t.Fatal(err)
		}
		if cost, err := bcrypt.Cost(hash); err != nil || cost != tc.want || bcrypt.CompareHashAndPassword(hash, []byte(tc.password)) != nil {
			t.Fatal("incorrect password upgrade")
		}
	}
	prefix := strings.Repeat("x", 72)
	seed(prefix, 5)
	input["password"] = prefix + "suffix"
	for _, path := range []string{"login", "confirm-password"} {
		result := f.call(t, 422, "POST", "/auth/"+path, input, a, "")
		if !strings.Contains(result["message"].(string), "Reset your password") {
			t.Fatal("partial match was not directed to reset")
		}
	}
	input["password"] = "wrong" + prefix
	result := f.call(t, 422, "POST", "/auth/login", input, "", "")
	if strings.Contains(result["message"].(string), "Reset your password") {
		t.Fatal("disclosed partial match for invalid prefix")
	}
}

func TestPasswordLengthAsStored(t *testing.T) {
	f := setup(t, nil)
	input := creds()
	pw := strings.Repeat("Ａ", 25)
	input["password"], input["password_confirmation"] = pw, pw
	f.call(t, 200, "POST", "/auth/register", input, "", "")
	f.call(t, 200, "POST", "/auth/login", input, "", "")
	input["password"] = strings.Repeat("A", 25)
	f.call(t, 200, "POST", "/auth/login", input, "", "")
}
