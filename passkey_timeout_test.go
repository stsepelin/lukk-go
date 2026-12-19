//go:build integration

package lukk

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stsepelin/lukk-go/models"
)

func TestPasskeyTimeout(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name             string
		seconds          int64
		explicitZero     bool
		wantMS, lifetime int64
	}{
		{"default", 0, false, 300000, 330},
		{"positive", 90, false, 90000, 120},
		{"zero", 0, true, 0, 30},
		{"negative", -5, false, 0, 25},
		{"expired", -31, false, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t, func(c *Config) {
				keyConfig(c)
				c.PasskeyTTL, c.ZeroPasskeyTTL = tc.seconds, tc.explicitZero
			})
			key, access, proof := keyAccount(t, f)
			check := func(options object) {
				t.Helper()
				got, exists := options["timeout"]
				if exists != (tc.wantMS > 0) || exists && got != float64(tc.wantMS) {
					t.Fatalf("timeout %v, present %v, want %d ms", got, exists, tc.wantMS)
				}
			}
			check(f.call(t, 200, "POST", "/auth/passkeys/registration-options", nil, access, proof))
			for _, path := range []string{"/auth/passkeys/login-options", "/auth/confirm-passkey/options"} {
				check(f.call(t, 200, "POST", path, nil, access, "")["options"].(object))
			}
			var n int
			if err := f.row(t.Context(), "SELECT count(*) FROM lukk_challenges WHERE kind IN ('registration','passkey','step-up') AND expires-created=?", tc.lifetime).Scan(&n); err != nil || n != 3 {
				t.Fatalf("found %d ceremonies with lifetime %d: %v", n, tc.lifetime, err)
			}
			if tc.lifetime == 0 {
				return
			}
			if err := key.enroll(t, f, access, proof); err != nil {
				t.Fatal(err)
			}
			in := key.assertion(t, f, "")
			f.nowAt = f.nowAt.Add(time.Duration(tc.lifetime-1) * time.Second)
			if _, err := f.FinishPasskeyLogin(t.Context(), "client", in); err != nil {
				t.Fatal(err)
			}
			in = key.assertion(t, f, "")
			f.nowAt = f.nowAt.Add(time.Duration(tc.lifetime) * time.Second)
			if _, err := f.FinishPasskeyLogin(t.Context(), "client", in); err == nil {
				t.Fatal("accepted expired assertion")
			}
		})
	}
}

func TestPasskeyTimeoutConfiguration(t *testing.T) {
	for _, cfg := range []Config{{PasskeyTTL: 315360001}, {PasskeyTTL: 1, ZeroPasskeyTTL: true}} {
		if cfg.defaults() == nil {
			t.Fatal("invalid passkey lifetime accepted")
		}
	}
	child := Config{Guard: "staff"}
	if err := child.inheritGuard(Config{ZeroPasskeyTTL: true}); err != nil || !child.ZeroPasskeyTTL {
		t.Fatal("did not inherit zero passkey lifetime", err)
	}
}

// Custom ceremonies supply milliseconds directly, unlike the CLI's seconds.
func TestPasskeyCeremonyMilliseconds(t *testing.T) {
	for _, ms := range []int{1, 0, -5} {
		var creation PasskeyCreationOptions
		var assertion PasskeyAssertionOptions
		creation.Timeout, assertion.Timeout = ms, ms
		for _, options := range []any{creation, assertion} {
			raw, err := json.Marshal(options)
			if err != nil {
				t.Fatal(err)
			}
			var fields object
			if err := json.Unmarshal(raw, &fields); err != nil {
				t.Fatal(err)
			}
			if got, ok := fields["timeout"]; ok != (ms > 0) || ok && got != float64(ms) {
				t.Fatalf("%T timeout %d emitted %v", options, ms, got)
			}
		}
	}
}

// A credential read can wait for another transaction or a remote store.
// Advance the fixture clock after the challenge has already been consumed.
type delayedPasskeyRead struct {
	PasskeyRepository
	wait func()
}

func (d delayedPasskeyRead) AllForUser(ctx context.Context, id int64) ([]models.Passkey, error) {
	d.wait()
	return d.PasskeyRepository.AllForUser(ctx, id)
}

func TestPasskeyDeadlineDuringVerification(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"registration", "passkey", "step-up"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			f := setup(t, func(c *Config) {
				keyConfig(c)
				c.PasskeyTTL = 1
			})
			key, access, proof := keyAccount(t, f)
			var finish func() error
			if kind == "registration" {
				options, err := f.StartPasskeyRegistration(ctx, access, proof)
				if err != nil {
					t.Fatal(err)
				}
				credential := key.wire(t, options.Challenge, true)
				finish = func() error {
					return f.FinishPasskeyRegistration(ctx, access, proof, "desk", credential)
				}
			} else {
				if err := key.enroll(t, f, access, proof); err != nil {
					t.Fatal(err)
				}
				if kind == "passkey" {
					in := key.assertion(t, f, "")
					finish = func() error {
						_, err := f.FinishPasskeyLogin(ctx, "client", in)
						return err
					}
				} else {
					in := key.assertion(t, f, access)
					finish = func() error {
						_, err := f.FinishPasskeyConfirmation(ctx, "client", access, in)
						return err
					}
				}
			}
			waited := false
			f.cfg.Passkeys = delayedPasskeyRead{f.cfg.Passkeys, func() {
				waited = true
				f.nowAt = f.nowAt.Add(31 * time.Second)
			}}
			requireRefusal(t, finish(), 422, "credential")
			if !waited {
				t.Fatal("credential lookup did not run")
			}
			var changed int
			if err := f.row(ctx, "SELECT count(*) FROM lukk_credentials WHERE last_used IS NOT NULL OR ?='registration'", kind).Scan(&changed); err != nil || changed != 0 {
				t.Fatal("expired ceremony wrote a credential", err)
			}
		})
	}
}
