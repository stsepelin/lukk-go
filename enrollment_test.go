//go:build integration

package lukk

import (
	"net/url"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

func TestFactorActionsAndUnreadableSecret(t *testing.T) {
	ctx := t.Context()
	f := setup(t, func(c *Config) {
		c.TwoFactor = true
		c.Users = SubjectUsers{Generate: func() string { return "public-id" }}
		c.LockoutAttempts = 1
		c.LoginTimebox = time.Millisecond
	})
	token, _ := f.register(t)
	const subject = "public-id"
	if was, err := f.DisableTwoFactor(ctx, subject, ""); err != nil || was {
		t.Fatal("disabled absent factor", err)
	}
	_, err := f.RegenerateRecoveryCodes(ctx, subject)
	requireRefusal(t, err, 409, "two_factor")
	enrollment, err := f.EnableTwoFactor(ctx, subject)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse(enrollment.URI)
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(uri.Query().Get("secret"), f.nowAt)
	if err != nil {
		t.Fatal(err)
	}
	rotated := f.cfg
	rotated.EncryptionKey = []byte(secret()[:32])
	other, err := NewWithDatabase(f.db, rotated)
	if err != nil {
		t.Fatal(err)
	}
	other.now = f.now
	requireRefusal(t, other.ConfirmTwoFactor(ctx, subject, "caller", code), 422, "code")
	_, err = other.RegenerateRecoveryCodes(ctx, subject)
	requireRefusal(t, err, 409, "two_factor")
	if counts, err := f.CountRecoveryCodes(ctx, token); err != nil || counts.Remaining != len(enrollment.RecoveryCodes) {
		t.Fatal("unreadable pending enrollment changed codes", counts, err)
	}
	if err = f.ConfirmTwoFactor(ctx, subject, "caller", code); err != nil {
		t.Fatal(err)
	}
	requireRefusal(t, f.ConfirmTwoFactor(ctx, subject, "caller", code), 409, "code")
	_, err = f.EnableTwoFactor(ctx, subject)
	requireRefusal(t, err, 409, "two_factor")
	codes, err := other.RegenerateRecoveryCodes(ctx, subject)
	if err != nil || len(codes) != len(enrollment.RecoveryCodes) || codes[0] == enrollment.RecoveryCodes[0] {
		t.Fatal("code rotation failed", err)
	}
	pending, err := other.Attempt(ctx, "caller", "user@example.com", "password")
	if err != nil {
		t.Fatal(err)
	}
	_, err = other.CompleteChallenge(ctx, "caller", Challenge{Token: pending.ChallengeToken, Code: code})
	requireRefusal(t, err, 422, "code")
	recovered, err := other.CompleteChallenge(ctx, "caller", Challenge{Token: pending.ChallengeToken, RecoveryCode: codes[0]})
	if err != nil {
		t.Fatal(err)
	}
	counts, err := other.CountRecoveryCodes(ctx, recovered.AccessToken)
	if err != nil || counts.Remaining != len(codes)-1 || counts.Total != len(codes) {
		t.Fatal("used code count", counts, err)
	}
	current, err := other.ClaimSession(ctx, recovered.AccessToken)
	if err != nil || current == nil {
		t.Fatal("recovery failed", err)
	}
	if was, err := other.DisableTwoFactor(ctx, subject, current.FamilyID); err != nil || !was {
		t.Fatal("confirmed factor not removed", err)
	}
	f.call(t, 401, "GET", "/user", nil, token, "")
	f.call(t, 200, "GET", "/user", nil, recovered.AccessToken, "")
}

func TestLockedCodeIsNotConsumed(t *testing.T) {
	f := setup(t, func(c *Config) {
		c.TwoFactor = true
		c.LockoutAttempts = 1
		c.ReleaseAfter = 2
		c.LoginTimebox = time.Millisecond
	})
	f.nowAt = f.nowAt.Truncate(30 * time.Second)
	ctx := t.Context()
	f.register(t)
	enrollment, err := f.EnableTwoFactor(ctx, "1")
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse(enrollment.URI)
	if err != nil {
		t.Fatal(err)
	}
	code := func() string {
		c, err := totp.GenerateCode(uri.Query().Get("secret"), f.nowAt)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if err = f.ConfirmTwoFactor(ctx, "1", "caller", code()); err != nil {
		t.Fatal(err)
	}
	f.nowAt = f.nowAt.Add(30 * time.Second)
	login, err := f.Attempt(ctx, "caller", "user@example.com", "password")
	if err != nil {
		t.Fatal(err)
	}
	attempt := Challenge{Token: login.ChallengeToken, Code: "wrong"}
	_, err = f.CompleteChallenge(ctx, "caller", attempt)
	requireRefusal(t, err, 422, "code")
	attempt.Code = code()
	_, err = f.CompleteChallenge(ctx, "caller", attempt)
	requireRefusal(t, err, 423, "code")
	f.nowAt = f.nowAt.Add(3 * time.Second)
	if _, err = f.CompleteChallenge(ctx, "caller", attempt); err != nil {
		t.Fatal("locked check consumed code", err)
	}
}

func TestFailedEnrollmentConsumesBudget(t *testing.T) {
	f := setup(t, func(c *Config) {
		c.TwoFactor = true
		c.Limits = map[string]RateLimit{"otp": {Attempts: 1, DecaySeconds: 40}}
	})
	token, _ := f.register(t)
	proof := f.call(t, 200, "POST", "/auth/confirm-password", creds(), token, "")["confirmation_token"].(string)
	for _, status := range []int{422, 429} {
		f.call(t, status, "POST", "/auth/two-factor/confirm", object{"code": "wrong"}, token, proof)
	}
}

func TestChallengeBoundToPassword(t *testing.T) {
	for _, mode := range []string{"totp", "recovery", "missing fingerprint", "other challenge"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			f := setup(t, func(c *Config) { c.TwoFactor = true; c.LoginTimebox = time.Millisecond })
			f.register(t)
			factor, err := f.EnableTwoFactor(ctx, "1")
			if err != nil {
				t.Fatal(err)
			}
			uri, err := url.Parse(factor.URI)
			if err != nil {
				t.Fatal(err)
			}
			code := func() string {
				value, err := totp.GenerateCode(uri.Query().Get("secret"), f.nowAt)
				if err != nil {
					t.Fatal(err)
				}
				return value
			}
			if err = f.ConfirmTwoFactor(ctx, "1", "caller", code()); err != nil {
				t.Fatal(err)
			}
			f.nowAt = f.nowAt.Add(30 * time.Second)
			password := "password"
			attempt := func() string {
				result, err := f.Attempt(ctx, "caller", "user@example.com", password)
				if err != nil || result.ChallengeToken == "" {
					t.Fatal("missing challenge", err)
				}
				return result.ChallengeToken
			}
			pending := Challenge{Token: attempt(), RecoveryCode: factor.RecoveryCodes[0]}
			switch mode {
			case "missing fingerprint", "other challenge":
				payload := []byte("pwd")
				if mode == "other challenge" {
					if err = f.row(ctx, "SELECT payload FROM lukk_challenges WHERE digest=?", f.bucket(attempt())).Scan(&payload); err != nil {
						t.Fatal(err)
					}
				}
				_, err = f.db.ExecContext(ctx, "UPDATE lukk_challenges SET payload=? WHERE digest=?", payload, f.bucket(pending.Token))
			default:
				if mode == "totp" {
					pending.Code, pending.RecoveryCode = code(), ""
				}
				// An application can replace the hash without going through ChangePassword.
				password = "new-credential"
				hash, e := f.hasher().Make(password)
				if e != nil {
					t.Fatal(e)
				}
				_, err = f.db.ExecContext(ctx, "UPDATE lukk_users SET password=? WHERE id=1", []byte(hash))
			}
			if err != nil {
				t.Fatal(err)
			}
			pair, err := f.CompleteChallenge(ctx, "caller", pending)
			requireRefusal(t, err, 422, "challenge_token")
			if pair.AccessToken != "" {
				t.Fatal("issued a session for a stale challenge")
			}
			pending.Token = attempt()
			if _, err = f.CompleteChallenge(ctx, "caller", pending); err != nil {
				t.Fatal("refusal spent the second factor", err)
			}
		})
	}
}

func TestVerifyFactorWithoutMinting(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	const subject = "member-id"
	f := setup(t, func(c *Config) {
		c.TwoFactor = true
		c.LockoutAttempts = 1
		c.Users = SubjectUsers{Generate: func() string { return subject }}
	})
	_, _ = f.register(t)
	factor, err := f.EnableTwoFactor(ctx, subject)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse(factor.URI)
	if err != nil {
		t.Fatal(err)
	}
	code := func() string {
		value, err := totp.GenerateCode(uri.Query().Get("secret"), f.nowAt)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	pending, err := f.ChallengeTwoFactor(ctx, subject, "client", code(), "")
	requireRefusal(t, err, 422, "code")
	if pending != nil {
		t.Fatal("unconfirmed factor accepted")
	}
	if err = f.ConfirmTwoFactor(ctx, subject, "enroll", code()); err != nil {
		t.Fatal(err)
	}
	f.nowAt = f.nowAt.Add(61 * time.Second)
	login, err := f.Attempt(ctx, "login", "user@example.com", "password")
	if err != nil || login.ChallengeToken == "" {
		t.Fatal("missing challenge", err)
	}
	assertIdentity := func(p *Principal, err error) {
		t.Helper()
		if err != nil || p == nil || p.AuthIdentifier() != subject || p.FamilyID != "" || p.VerifiedClaims() != nil {
			t.Fatal("expected only the verified account", err)
		}
	}
	_, err = f.ChallengeTwoFactor(ctx, "missing", "client", code(), "")
	requireRefusal(t, err, 422, "code")
	assertIdentity(f.ChallengeTwoFactor(ctx, subject, "client", code(), ""))
	_, err = f.ChallengeTwoFactor(ctx, subject, "client", code(), "")
	requireRefusal(t, err, 422, "code")
	// A valid recovery code still unlocks a locked factor. The independently
	// authenticated host action must not have consumed the login challenge.
	challenge := Challenge{Token: login.ChallengeToken, RecoveryCode: factor.RecoveryCodes[0]}
	assertIdentity(f.VerifyTwoFactorChallenge(ctx, "login", challenge))
	_, err = f.CompleteChallenge(ctx, "login", Challenge{Token: login.ChallengeToken, RecoveryCode: factor.RecoveryCodes[1]})
	requireRefusal(t, err, 422, "challenge_token")
	_, err = f.ChallengeTwoFactor(ctx, subject, "client", "", challenge.RecoveryCode)
	requireRefusal(t, err, 422, "code")
	assertIdentity(f.ChallengeTwoFactor(ctx, subject, "client", "", factor.RecoveryCodes[1]))
	families, err := f.SessionsForSubject(ctx, subject)
	if err != nil || len(families) != 1 {
		t.Fatal("verification created a new session", err)
	}
}

type windowOTP struct {
	TOTPProvider
	at time.Time
}

func (otp *windowOTP) Validate(_ string, _ string, at time.Time) (bool, error) {
	return at.Equal(otp.at), nil
}

func TestFactorLimits(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                         string
		window, count, limit, issued int
	}{
		{"negative", -1, -1, 0, 1},
		{"defaults", 0, 0, 1, 8},
		{"boundaries", 1, 100, 1, 100},
		{"oversized", 100, 150, 1, 100},
	} {
		t.Run(tc.name, func(t *testing.T) {
			otp := &windowOTP{}
			f := setup(t, func(c *Config) { c.TwoFactor = true; c.OTP = otp; c.RecoveryCodes = tc.count; c.OTPWindow = tc.window })
			f.nowAt = f.nowAt.Truncate(30 * time.Second)
			access, _ := f.register(t)
			enrolled, err := f.EnableTwoFactor(t.Context(), "1")
			if err != nil || len(enrolled.RecoveryCodes) != tc.issued {
				t.Fatal("issued code count", len(enrolled.RecoveryCodes), err)
			}
			if counts, err := f.CountRecoveryCodes(t.Context(), access); err != nil || counts.Total != tc.issued || counts.Remaining != tc.issued {
				t.Fatal("reported count", counts, err)
			}
			otp.at = f.nowAt.Add(-time.Duration(tc.limit+1) * 30 * time.Second)
			requireRefusal(t, f.ConfirmTwoFactor(t.Context(), "1", "client", "123456"), 422, "code")
			otp.at = otp.at.Add(30 * time.Second)
			if err := f.ConfirmTwoFactor(t.Context(), "1", "client", "123456"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRecoveryCountIgnoresMalformedMarkers(t *testing.T) {
	ctx := t.Context()
	f := setup(t, func(c *Config) { c.TwoFactor = true })
	access, _ := f.register(t)
	enrollment, err := f.EnableTwoFactor(ctx, "1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.ExecContext(ctx, "INSERT INTO lukk_recovery(user_id,digest) VALUES(1,?)", []byte("5")); err != nil {
		t.Fatal(err)
	}
	want := len(enrollment.RecoveryCodes)
	if n, err := f.RecoveryCodesRemaining(ctx, "1"); err != nil || n != want {
		t.Fatal("trusted count", n, err)
	}
	if n, err := f.CountRecoveryCodes(ctx, access); err != nil || n.Remaining != want {
		t.Fatal("session count", n, err)
	}
}
