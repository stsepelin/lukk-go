//go:build integration

package lukk

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/stsepelin/lukk-go/models"
)

// Feature/TwoFactorTest.php:779. The confirmation can outlive a partially
// cleared enrollment. A newly issued seed must always start unconfirmed.
func TestFactorStaleConfirmation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t, func(c *Config) { c.TwoFactor = true; c.LoginTimebox = time.Millisecond; c.RateMultiplier = 20 })
	access, _ := f.register(t)
	if _, err := f.db.ExecContext(ctx, "UPDATE lukk_users SET confirmed=?, last_step=? WHERE id=1", f.nowAt.Unix(), f.nowAt.Unix()/30); err != nil {
		t.Fatal(err)
	}
	login, err := f.Attempt(ctx, "client", "user@example.com", "password")
	if err != nil || login.Pair == nil || login.ChallengeToken != "" {
		t.Fatal("missing seed challenged at login", err)
	}
	requireRefusal(t, f.ConfirmTwoFactor(ctx, "1", "client", "000000"), 422, "code")
	proof := f.call(t, 200, "POST", "/auth/confirm-password", creds(), access, "")["confirmation_token"].(string)
	start := f.call(t, 200, "POST", "/auth/two-factor", nil, access, proof)
	link, err := url.Parse(start["otpauth_uri"].(string))
	if err != nil {
		t.Fatal("invalid provisioning URL")
	}
	var confirmed, last sql.NullInt64
	if err = f.row(ctx, "SELECT confirmed,last_step FROM lukk_users WHERE id=1").Scan(&confirmed, &last); err != nil || confirmed.Valid || last.Valid {
		t.Fatal("old confirmation or replay marker survived", err)
	}
	_, err = f.ChallengeTwoFactor(ctx, "1", "client", "", start["recovery_codes"].([]any)[0].(string))
	requireRefusal(t, err, 422, "code")
	for _, body := range []object{{}, {"code": []string{"123456"}}} {
		f.call(t, 422, "POST", "/auth/two-factor/confirm", body, access, proof)
	}
	code, err := totp.GenerateCode(link.Query().Get("secret"), f.nowAt)
	if err != nil {
		t.Fatal(err)
	}
	f.call(t, 204, "POST", "/auth/two-factor/confirm", object{"code": code}, access, proof)
	conflict := f.call(t, 409, "POST", "/auth/two-factor", nil, access, proof)
	if conflict["message"] != "Two-factor authentication is already enabled. Disable it first to enrol again." {
		t.Fatal("wrong conflict message")
	}
}

// Feature/TwoFactorTest.php:791 and Unit/TwoFactorProviderTest.php:20–81.
func TestFactorProvisioning(t *testing.T) {
	t.Parallel()
	provider := TOTPProvider{}
	secret, uri, err := provider.Generate("Demo App / QA", "ada+test@example.com")
	if err != nil || len(secret) != 32 {
		t.Fatal("unexpected seed size", len(secret), err)
	}
	if uri != "otpauth://totp/Demo%20App%20%2F%20QA:ada%2Btest%40example.com?secret="+secret+"&issuer=Demo%20App%20%2F%20QA&algorithm=SHA1&digits=6&period=30" {
		t.Error("URI did not escape issuer and address like the PHP provider")
	}
	at := time.Unix(1_750_000_000, 0)
	for _, seed := range []string{secret, strings.ToLower(secret), "JBSWY3DPEHPK3PXP", "JBSWY3DP", "JBSWY3DPEHPK3PXP "} {
		code, err := totp.GenerateCode(seed, at)
		if err != nil {
			t.Fatal("could not create fixture")
		}
		ok, err := provider.Validate(seed, code, at)
		valid := len(seed) >= 16 && strings.TrimSpace(seed) == seed
		if ok != valid || valid && err != nil {
			t.Errorf("wrong handling of %d-character seed", len(seed))
		}
	}
	if ok, err := provider.Validate("not base32!", "123456", at); ok || err == nil {
		t.Error("bad seed was not reported")
	}
}

type factorProbe struct {
	TOTPProvider
	verify func()
}

func (p factorProbe) Validate(_ string, code string, _ time.Time) (bool, error) {
	p.verify()
	return code == "123456", nil
}

func factorAccountFixture(t *testing.T, configure func(*Config)) (*fixture, Enrollment) {
	t.Helper()
	f := setup(t, func(c *Config) {
		c.TwoFactor = true
		c.ExactOTP = true
		c.LoginTimebox = time.Millisecond
		c.RateMultiplier = 100
		c.OTP = factorProbe{verify: func() {}}
		configure(c)
	})
	f.register(t)
	factor, err := f.EnableTwoFactor(t.Context(), "1")
	if err != nil {
		t.Fatal(err)
	}
	if err = f.ConfirmTwoFactor(t.Context(), "1", "enroll", "123456"); err != nil {
		t.Fatal(err)
	}
	f.nowAt = f.nowAt.Add(30 * time.Second)
	return f, factor
}

func pendingFactor(t *testing.T, f *fixture) string {
	t.Helper()
	result, err := f.Attempt(t.Context(), "client", "user@example.com", "password")
	if err != nil || result.Pair != nil || result.ChallengeToken == "" {
		t.Fatal("expected second factor", err)
	}
	return result.ChallengeToken
}

// Feature/TwoFactorTest.php:458. The last slots can be reserved while
// none of their owners has marked the counter locked yet.
func TestFactorLostReservation(t *testing.T) {
	t.Parallel()
	f, enrollment := factorAccountFixture(t, func(c *Config) { c.LockoutAttempts = 3; c.ReleaseAfter = 61 })
	ctx := t.Context()
	token := pendingFactor(t, f)
	checked := 0
	f.cfg.OTP = factorProbe{verify: func() { checked++ }}
	key := LockoutSubject{UserID: 1, Guard: "api", Purpose: guardPurpose("api", "two_factor")}
	now := f.nowAt.Unix()
	if err := (DatabaseLockouts{}).StoreAttempt(f.db.Context(ctx), key, models.Lockout{Attempts: 3, FirstFailed: &now, LastFailed: now}); err != nil {
		t.Fatal(err)
	}
	_, err := f.CompleteChallenge(ctx, "a", Challenge{Token: token, Code: "123456"})
	if refusal := requireRefusal(t, err, 423, "code"); refusal.RetryAfter != 61*time.Second || checked != 0 {
		t.Fatal("exhausted reservation reached verifier")
	}
	_, err = f.CompleteChallenge(ctx, "b", Challenge{Token: token, RecoveryCode: enrollment.RecoveryCodes[0]})
	if err != nil {
		t.Fatal("recovery failed", err)
	}
	if _, err = (DatabaseLockouts{}).Find(f.db.Context(ctx), key); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("recovery left the account locked", err)
	}
}

// A provider can withdraw verified status even while the local user row is locked.
type verificationSwitch struct {
	DatabaseUsers
	verified  bool
	lookupErr error
}

func (s *verificationSwitch) FindByID(ctx context.Context, id int64) (models.User, error) {
	if s.lookupErr != nil {
		return models.User{}, s.lookupErr
	}
	u, err := s.DatabaseUsers.FindByID(ctx, id)
	if !s.verified {
		u.Verified = nil
	}
	return u, err
}

func TestFactorVerificationGate(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f, setup := factorAccountFixture(t, func(c *Config) {})
	f.cfg.BlockUnverified = true
	_, err := f.Attempt(ctx, "client", "user@example.com", "wrong")
	requireRefusal(t, err, 422, "email")
	_, err = f.Attempt(ctx, "client", "user@example.com", "password")
	requireRefusal(t, err, 403, "")
	if _, err = f.db.ExecContext(ctx, "UPDATE lukk_users SET verified=? WHERE id=1", f.nowAt.Unix()); err != nil {
		t.Fatal(err)
	}
	token := pendingFactor(t, f)
	provider := &verificationSwitch{}
	f.cfg.Users = provider
	var used []int
	f.cfg.Hooks.OnEvent = func(_ context.Context, e Event) {
		if e.Kind == RecoveryCodeUsed {
			used = append(used, e.Remaining)
		}
	}
	for _, in := range []Challenge{{Token: token, Code: "123456"}, {Token: token, RecoveryCode: setup.RecoveryCodes[0]}} {
		_, err = f.CompleteChallenge(ctx, "client", in)
		requireRefusal(t, err, 403, "")
	}
	if len(used) != 0 {
		t.Fatal("recovery spent before email check")
	}
	provider.verified = true
	pair, err := f.CompleteChallenge(ctx, "client", Challenge{Token: token, RecoveryCode: setup.RecoveryCodes[0]})
	if err != nil || pair.AccessToken == "" || !slices.Equal(used, []int{7}) {
		t.Fatal("recovery code lost", used, err)
	}
	token = pendingFactor(t, f)
	f.cfg.OTP = factorProbe{verify: func() { provider.verified = false }}
	pair, err = f.CompleteChallenge(ctx, "client", Challenge{Token: token, Code: "123456"})
	requireRefusal(t, err, 403, "")
	if pair.AccessToken != "" {
		t.Fatal("unverified account received a token")
	}
	if rows, err := f.SessionsForSubject(ctx, "1"); err != nil || len(rows) != 2 {
		t.Fatal("unexpected session after losing verification", len(rows), err)
	}
}

func TestFactorLookupAfterVerification(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f, _ := factorAccountFixture(t, func(c *Config) {})
	if _, err := f.db.ExecContext(ctx, "UPDATE lukk_users SET verified=? WHERE id=1", f.nowAt.Unix()); err != nil {
		t.Fatal(err)
	}
	f.cfg.BlockUnverified = true
	token := pendingFactor(t, f)
	provider := &verificationSwitch{verified: true}
	f.cfg.Users = provider
	in := Challenge{Token: token, Code: "123456"}
	f.cfg.OTP = factorProbe{verify: func() { provider.lookupErr = errInjectedIO }}
	if pair, err := f.CompleteChallenge(ctx, "client", in); !errors.Is(err, errInjectedIO) || pair.AccessToken != "" {
		t.Fatal("failed verification read minted a session", err)
	}
	provider.lookupErr = nil
	f.cfg.OTP = factorProbe{verify: func() { provider.lookupErr = sql.ErrNoRows }}
	_, err := f.CompleteChallenge(ctx, "client", in)
	requireRefusal(t, err, 422, "challenge_token")
	provider.lookupErr = nil
	if rows, err := f.SessionsForSubject(ctx, "1"); err != nil || len(rows) != 1 {
		t.Fatal("unexpected session after losing account", len(rows), err)
	}
}

// Feature/TwoFactorTest.php:239,297. Each IP gets a fresh caller budget.
// The exhausted account budget still applies to a different challenge.
func TestFactorAccountBudget(t *testing.T) {
	t.Parallel()
	f, _ := factorAccountFixture(t, func(c *Config) {
		c.RateMultiplier = 1
		c.Limits = map[string]RateLimit{"two_factor": {Attempts: 1, DecaySeconds: 45}}
	})
	ctx := t.Context()
	challenge := pendingFactor(t, f)
	_, err := f.CompleteChallenge(ctx, "192.0.2.1", Challenge{Token: challenge, Code: "wrong"})
	requireRefusal(t, err, 422, "code")
	challenge = pendingFactor(t, f)
	in := Challenge{Token: challenge, Code: "123456"}
	_, err = f.CompleteChallenge(ctx, "192.0.2.2", in)
	refusal := requireRefusal(t, err, 429, "code")
	if refusal.RetryAfter != 45*time.Second || !strings.Contains(refusal.Fields["code"], "45 seconds") {
		t.Fatal("incorrect retry time", refusal.RetryAfter)
	}
	f.nowAt = f.nowAt.Add(45 * time.Second)
	pair, err := f.CompleteChallenge(ctx, "192.0.2.2", in)
	if err != nil || !slices.Equal(f.verify(pair.AccessToken).AMR, []string{"pwd", "otp", "mfa"}) {
		t.Fatal("throttled factor did not survive until retry", err)
	}
}

// Feature/TwoFactorTest.php:351–458. Wrong recovery codes never drive
// the TOTP lock. Correct recovery clears it without a second TOTP check.
func TestFactorLockSeparation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f, enrollment := factorAccountFixture(t, func(c *Config) { c.LockoutAttempts = 2 })
	key := LockoutSubject{UserID: 1, Guard: "api", Purpose: guardPurpose("api", "two_factor")}
	var used []int
	var locked []string
	f.cfg.Hooks.OnEvent = func(_ context.Context, e Event) {
		switch e.Kind {
		case RecoveryCodeUsed:
			used = append(used, e.Remaining)
		case AccountLocked:
			locked = append(locked, e.Purpose)
		}
	}
	for range 4 {
		_, err := f.CompleteChallenge(ctx, "client", Challenge{Token: pendingFactor(t, f), RecoveryCode: "invalid"})
		requireRefusal(t, err, 422, "code")
	}
	if _, err := (DatabaseLockouts{}).Find(f.db.Context(ctx), key); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("recovery failed into TOTP lock", err)
	}
	token := pendingFactor(t, f)
	_, err := f.CompleteChallenge(ctx, "client", Challenge{Token: token, Code: "invalid"})
	requireRefusal(t, err, 422, "code")
	if _, err = f.CompleteChallenge(ctx, "client", Challenge{Token: token, Code: "123456"}); err != nil {
		t.Fatal("failed last slot", err)
	}
	if len(locked)+len(used) != 0 {
		t.Fatal("incorrect event on correct TOTP or refused recovery")
	}
	if _, err := (DatabaseLockouts{}).Find(f.db.Context(ctx), key); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("correct TOTP did not clear reservations", err)
	}
	f.nowAt = f.nowAt.Add(30 * time.Second)
	for range 2 {
		_, err = f.CompleteChallenge(ctx, "client", Challenge{Token: pendingFactor(t, f), Code: "invalid"})
		requireRefusal(t, err, 422, "code")
	}
	if !slices.Equal(locked, []string{"two_factor"}) {
		t.Fatal("incorrect lock events", locked)
	}
	token = pendingFactor(t, f)
	_, err = f.CompleteChallenge(ctx, "client", Challenge{Token: token, Code: "123456", RecoveryCode: "invalid"})
	requireRefusal(t, err, 422, "code")
	_, err = f.CompleteChallenge(ctx, "client", Challenge{Token: token, Code: "123456"})
	requireRefusal(t, err, 423, "code")
	if _, err = f.CompleteChallenge(ctx, "client", Challenge{Token: token, RecoveryCode: enrollment.RecoveryCodes[0]}); err != nil || !slices.Equal(used, []int{7}) {
		t.Fatal("recovery did not unlock", used, err)
	}
	if _, err = f.CompleteChallenge(ctx, "client", Challenge{Token: pendingFactor(t, f), Code: "123456"}); err != nil {
		t.Fatal("TOTP failed after unlocking", err)
	}
}

// Feature/TwoFactorTest.php:552,571. An encrypted empty seed can be read
// but may never be handed to a custom provider that accepts every input.
func TestFactorEmptySeed(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t, func(c *Config) {
		c.TwoFactor = true
		c.OTP = factorProbe{verify: func() { t.Fatal("empty seed reached verifier") }}
	})
	f.register(t)
	var handle string
	if err := f.row(ctx, "SELECT handle FROM lukk_users WHERE id=1").Scan(&handle); err != nil {
		t.Fatal(err)
	}
	empty := f.box.Seal(nil, nil, nil, []byte(handle))
	if _, err := f.db.ExecContext(ctx, "UPDATE lukk_users SET totp=? WHERE id=1", empty); err != nil {
		t.Fatal(err)
	}
	requireRefusal(t, f.ConfirmTwoFactor(ctx, "1", "client", "123456"), 422, "code")
	if _, err := f.db.ExecContext(ctx, "UPDATE lukk_users SET confirmed=? WHERE id=1", f.nowAt.Unix()); err != nil {
		t.Fatal(err)
	}
	_, err := f.ChallengeTwoFactor(ctx, "1", "client", "123456", "")
	requireRefusal(t, err, 422, "code")
}

// Feature/TwoFactorTest.php:865. Two distinct recovery codes for a
// single challenge must never produce more than one session.
func TestFactorConcurrentRedemption(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f, enrollment := factorAccountFixture(t, func(c *Config) {})
	token := pendingFactor(t, f)
	start := make(chan struct{})
	result := make(chan error, 2)
	for _, code := range enrollment.RecoveryCodes[:2] {
		go func() {
			<-start
			_, err := f.CompleteChallenge(ctx, "client", Challenge{Token: token, RecoveryCode: code})
			result <- err
		}()
	}
	close(start)
	a, b := <-result, <-result
	if a != nil {
		a, b = b, a
	}
	if a != nil {
		t.Fatal("neither attempt succeeded", a, b)
	}
	requireRefusal(t, b, 422, "challenge_token")
	if rows, err := f.SessionsForSubject(ctx, "1"); err != nil || len(rows) != 2 {
		t.Fatal("wrong session count", len(rows), err)
	}
	if n, err := f.RecoveryCodesRemaining(ctx, "1"); err != nil || n != len(enrollment.RecoveryCodes)-1 {
		t.Fatal("wrong recovery count", n, err)
	}
}

// A legacy failure-only repository can report a lock between the
// preflight and its locked read. It must still be honored.
func TestFactorFailureOnlyStore(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f, _ := factorAccountFixture(t, func(c *Config) { c.LockoutAttempts = 2 })
	f.cfg.Lockouts = struct{ LockoutRepository }{lockAfterRead{}}
	_, err := f.ChallengeTwoFactor(ctx, "1", "client", "123456", "")
	requireRefusal(t, err, 423, "code")
}

func TestFactorPendingCancellation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	var disabled int
	f := setup(t, func(c *Config) {
		c.TwoFactor = true
		c.Hooks.OnEvent = func(_ context.Context, e Event) {
			if e.Kind == TwoFactorAuthenticationDisabled {
				disabled++
			}
		}
	})
	primary, _ := f.register(t)
	other, err := f.StartSession(ctx, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.ExecContext(ctx, "UPDATE lukk_users SET email=NULL WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	factor, err := f.EnableTwoFactor(ctx, "1")
	if err != nil || !strings.Contains(factor.URI, ":1?") {
		t.Fatal("missing account label fallback", err)
	}
	codes, err := f.RegenerateRecoveryCodes(ctx, "1")
	if err != nil || len(codes) != 8 || codes[0] == factor.RecoveryCodes[0] {
		t.Fatal("pending code rotation", err)
	}
	for range 2 {
		if confirmed, err := f.DisableTwoFactor(ctx, "1", ""); err != nil || confirmed {
			t.Fatal("pending factor reported as enabled", err)
		}
		f.call(t, 200, "GET", "/user", nil, other.AccessToken, "")
		f.call(t, 200, "GET", "/user", nil, primary, "")
	}
	if disabled != 1 {
		t.Fatal("expected exactly one removal notification", disabled)
	}
	if n, err := f.RecoveryCodesRemaining(ctx, "1"); err != nil || n != 0 {
		t.Fatal("pending recovery codes survived", n, err)
	}
}

func TestFactorDisabledAfterChallenge(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f, enrollment := factorAccountFixture(t, func(c *Config) {})
	in := Challenge{Token: pendingFactor(t, f), RecoveryCode: enrollment.RecoveryCodes[0]}
	if _, err := f.db.ExecContext(ctx, "UPDATE lukk_users SET confirmed=NULL WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	_, err := f.CompleteChallenge(ctx, "client", in)
	requireRefusal(t, err, 422, "code")
	if n, err := f.RecoveryCodesRemaining(ctx, "1"); err != nil || n != len(enrollment.RecoveryCodes) {
		t.Fatal("recovery code spent on disabled account", n, err)
	}
}

// A failed notification after commit cannot strand a session that should
// have been revoked. A caller without a family spares no local sessions.
func TestFactorRemovalSessionScope(t *testing.T) {
	for _, name := range []string{"named family", "no family"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			f, _ := factorAccountFixture(t, func(c *Config) {})
			current, err := f.StartSession(ctx, 1, nil)
			if err != nil {
				t.Fatal(err)
			}
			other, err := f.StartSession(ctx, 1, nil)
			if err != nil {
				t.Fatal(err)
			}
			keep := ""
			if name == "named family" {
				keep = f.verify(current.AccessToken).Family
			}
			sentinel := errors.New("notification failed")
			f.cfg.Hooks.OnEvent = func(_ context.Context, e Event) {
				if e.Kind == TwoFactorAuthenticationDisabled {
					panic(sentinel)
				}
			}
			func() {
				defer func() {
					if recover() != sentinel {
						t.Fatal("expected committed notification failure")
					}
				}()
				_, _ = f.DisableTwoFactor(ctx, "1", keep)
			}()
			f.cfg.Hooks.OnEvent = nil
			f.call(t, 401, "POST", "/auth/refresh", object{"refresh_token": other.RefreshToken}, "", "")
			status := 401
			if keep != "" {
				status = 200
			}
			f.call(t, status, "POST", "/auth/refresh", object{"refresh_token": current.RefreshToken}, "", "")
			if n, err := f.RecoveryCodesRemaining(ctx, "1"); err != nil || n != 0 {
				t.Fatal("listener prevented removal", n, err)
			}
		})
	}
}

// Feature/TwoFactorTest.php:162,184,189,906. A malformed imported
// recovery hash is a failed attempt. No login or model response leaks it.
func TestFactorCredentialBoundaries(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f, _ := factorAccountFixture(t, func(c *Config) {})
	u, err := f.cfg.Users.FindByID(f.db.Context(ctx), 1)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(u)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err = json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for name := range fields {
		if !slices.Contains([]string{"id", "name", "email", "username", "verified"}, name) {
			t.Fatal("unexpected user field", name)
		}
	}
	secret := f.sealImportedFactor("JBSWY3DPEHPK3PXP", []string{"unsupported-hash"}, u.Handle)
	if _, err = f.db.ExecContext(ctx, "UPDATE lukk_users SET totp=? WHERE id=1", secret); err != nil {
		t.Fatal(err)
	}
	login := f.call(t, 200, "POST", "/auth/login", creds(), "", "")
	if login["two_factor"] != true || login["access_token"] != nil || login["refresh_token"] != nil {
		t.Fatal("incomplete login leaked a token")
	}
	token := login["challenge_token"].(string)
	for _, body := range []object{{"challenge_token": token, "code": []string{"123456"}}, {"challenge_token": token, "recovery_code": "wrong"}} {
		f.call(t, 422, "POST", "/auth/two-factor-challenge", body, "", "")
	}
	f.call(t, 200, "POST", "/auth/two-factor-challenge", object{"challenge_token": token, "code": "123456"}, "", "")
}

func TestFactorExpiresDuringVerification(t *testing.T) {
	t.Parallel()
	f, _ := factorAccountFixture(t, func(c *Config) { c.ChallengeTTL = 10 })
	token := pendingFactor(t, f)
	now := f.nowAt
	f.cfg.OTP = factorProbe{verify: func() { f.nowAt = f.nowAt.Add(time.Minute) }}
	_, err := f.CompleteChallenge(t.Context(), "client", Challenge{Token: token, Code: "123456"})
	requireRefusal(t, err, 422, "challenge_token")
	var last int64
	if err := f.row(t.Context(), "SELECT last_step FROM lukk_users WHERE id=1").Scan(&last); err != nil || last >= now.Unix()/30 {
		t.Fatal("expired challenge spent the code", err)
	}
}

// Six-digit outputs can coincide across adjacent counters. The test provider
// deliberately returns the same valid value for every counter.
func TestFactorReplayAcrossOverlappingSteps(t *testing.T) {
	f, _ := factorAccountFixture(t, func(c *Config) {
		c.ExactOTP = false
		c.OTPWindow = 1
	})
	ctx := t.Context()
	token := pendingFactor(t, f)
	in := Challenge{Token: token, Code: "123456"}
	_, err := f.CompleteChallenge(ctx, "client", in)
	requireRefusal(t, err, 422, "code")
	// The original step's entire acceptance band is now behind us.
	f.nowAt = f.nowAt.Add(time.Minute)
	if _, err := f.CompleteChallenge(ctx, "client", in); err != nil {
		t.Fatal("refusal spent the challenge or rejected a later unrelated code", err)
	}
}
