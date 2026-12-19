//go:build integration && conformance

package lukk

import (
	"encoding/base32"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

func replayFactorCase(t *testing.T, op string, raw json.RawMessage) any {
	t.Helper()
	if op == "otpGenerate" || op == "otpProvision" {
		seed, uri, err := (TOTPProvider{}).Generate("Lukk", "user@example.com")
		if err != nil {
			t.Fatal(err)
		}
		if op == "otpGenerate" {
			_, err := base32.StdEncoding.DecodeString(seed)
			return []any{len(seed), err == nil}
		}
		u, err := url.Parse(uri)
		if err != nil {
			t.Fatal("invalid provisioning URL")
		}
		q := u.Query()
		return []any{strings.HasPrefix(uri, "otpauth://totp/Lukk:user%40example.com?") && q.Get("issuer") == "Lukk" && q.Get("secret") == seed, len(q.Get("secret")), q.Get("algorithm"), q.Get("digits"), q.Get("period")}
	}
	f := setup(t, func(c *Config) { c.TwoFactor = true })
	f.register(t)
	ctx := t.Context()
	if op == "otpDisable" {
		in := probeRead[struct{ Seed, Confirmed, Callback bool }](t, raw)
		var seed []byte
		if in.Seed {
			seed = []byte("unreadable")
		}
		var confirmed *int64
		if in.Confirmed {
			confirmed = new(f.nowAt.Unix())
		}
		if _, err := f.db.ExecContext(ctx, "UPDATE lukk_users SET totp=?,confirmed=? WHERE id=1", seed, confirmed); err != nil {
			t.Fatal(err)
		}
		if _, err := f.GenerateRecoveryCodes(ctx, "1", 2); err != nil {
			t.Fatal(err)
		}
		removed, err := f.DisableTwoFactor(ctx, "1", "")
		if err != nil {
			t.Fatal(err)
		}
		var noSeed, noConfirmation, noCodes bool
		var revoked int
		err = f.row(ctx, `SELECT totp IS NULL, confirmed IS NULL,
			NOT EXISTS (SELECT 1 FROM lukk_recovery WHERE user_id = 1),
			(SELECT count(*) FROM lukk_families WHERE user_id = 1 AND revoked IS NOT NULL)
			FROM lukk_users WHERE id = 1`).Scan(&noSeed, &noConfirmation, &noCodes, &revoked)
		if err != nil {
			t.Fatal(err)
		}
		var ended any
		if in.Callback {
			ended = revoked
		}
		return []any{removed, noSeed, noConfirmation, noCodes, ended}
	}

	// Fix the seed and clock for replay. A random enrollment can make the
	// fixture's deliberately wrong 000000 valid in an adjacent step.
	const seed = "JBSWY3DPEHPK3PXP"
	f.nowAt = time.Unix(1_700_000_000, 0)
	q := request{Server: f.Server}
	if err := q.withFactor(ctx, "1", func() error {
		sealed := q.box.Seal(nil, nil, []byte(seed), []byte(q.a.handle))
		_, err := q.tx.Exec("UPDATE lukk_users SET totp=? WHERE id=?", sealed, q.a.id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(seed, f.nowAt)
	if err != nil {
		t.Fatal("could not generate current code")
	}
	var accepted bool
	for _, kind := range probeRead[[]string](t, raw) {
		q := request{Server: f.Server}
		err := q.withFactor(ctx, "1", func() error {
			attempt := code
			switch kind {
			case "current":
			case "wrong":
				attempt = "000000"
			case "invalid", "short":
				seed := "not base32!"
				if kind == "short" {
					seed = "ABC"
				}
				q.a.totp = q.box.Seal(nil, nil, []byte(seed), []byte(q.a.handle))
			default:
				t.Fatal("unknown OTP fixture")
			}
			var err error
			accepted, err = q.checkCode(attempt)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return accepted
}
