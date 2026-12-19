//go:build integration && conformance

package lukk

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"go.laravel.com/web"
)

// PHP protects stack arguments with SensitiveParameter. Go does not
// serialize arguments in its error chain. Exercise the corresponding
// credential boundary and check both error formatting and structured logs.
// A returned credential or provisioning URI is intentionally secret.
func replayDiagnostics(t *testing.T, op string, raw json.RawMessage) bool {
	t.Helper()
	f := setup(t, func(c *Config) { c.TwoFactor = true })
	ctx := t.Context()
	marker := rand.Text()
	var input any
	var err error
	if op == "rotationTrace" {
		_, marker = f.register(t)
		if _, err = f.db.ExecContext(ctx, "DROP TABLE lukk_tokens"); err != nil {
			t.Fatal(err)
		}
		_, err = f.RotateRefreshToken(ctx, marker)
		if err == nil {
			t.Fatal("expected a storage error during rotation")
		}
		input = TokenPair{RefreshToken: marker}
	} else {
		args := probeRead[[3]string](t, raw)
		class, method, param := args[0], args[1], args[2]
		switch class {
		case "RotateRefreshToken":
			input = TokenPair{RefreshToken: marker}
			_, err = f.RotateRefreshToken(ctx, marker)
		case "EndSession":
			pair := TokenPair{}
			if param == "refreshTokens" {
				pair.RefreshToken = marker
			} else {
				pair.AccessToken = marker
			}
			input = pair
			err = f.EndSession(ctx, pair.AccessToken, []string{pair.RefreshToken}, "client")
		case "TokenIssuer", "FirebaseTokenIssuer":
			input = TokenPair{RefreshToken: marker}
			if bytes.Contains(f.refreshDigest(marker), []byte(marker)) {
				t.Fatal("unhashed refresh secret")
			}
		case "TokenVerifier", "FirebaseTokenVerifier", "AuthenticatedSessionController":
			input = TokenPair{AccessToken: marker}
			if class == "AuthenticatedSessionController" {
				r := httptest.NewRequest("GET", "/user", nil)
				r.Header.Set("Authorization", "Bearer "+marker)
				_, err = f.Authenticate(web.NewRequest(r))
			} else {
				_, err = f.Verify(ctx, marker)
			}
		case "ChallengeToken", "VerifyTwoFactorChallenge", "ChallengeTwoFactor", "ConfirmTwoFactor", "TwoFactorAuthenticatable", "User":
			// Go challenges are opaque references. All token reads resolve the
			// same digest instead of decoding different portions of a signed JWT.
			c := Challenge{Token: "token"}
			switch param {
			case "token", "challengeToken":
				c.Token = marker
				c.Code = "123456"
			case "recoveryCode":
				c.RecoveryCode = marker
			case "code":
				if class == "User" || class == "TwoFactorAuthenticatable" {
					c.RecoveryCode = marker
				} else {
					c.Code = marker
				}
			default:
				t.Fatalf("unmapped challenge argument %s", param)
			}
			input = c
			switch class {
			case "ConfirmTwoFactor":
				f.register(t)
				err = f.ConfirmTwoFactor(ctx, "1", "client", c.Code)
			case "ChallengeTwoFactor":
				f.register(t)
				_, err = f.ChallengeTwoFactor(ctx, "1", "client", c.Code, c.RecoveryCode)
			case "TwoFactorAuthenticatable", "User":
				f.register(t)
				_, err = f.UseRecoveryCode(ctx, "1", c.RecoveryCode)
			default:
				_, err = f.VerifyTwoFactorChallenge(ctx, "client", c)
			}
		case "ChangePassword":
			access, _ := f.register(t)
			change := PasswordChange{"incorrect", "replacement", "replacement"}
			if param == "current" {
				change.CurrentPassword = marker
			} else {
				change.Password = marker
				change.PasswordConfirmation = marker
			}
			input = change
			err = f.ChangePassword(ctx, "client", access, change)
		case "ConfirmPassword", "AttemptLogin", "HashablePassword":
			if class == "HashablePassword" {
				marker = strings.Repeat(marker, 4)
			}
			input = LoginCredentials{Fields: object{"password": marker}}
			if class == "ConfirmPassword" {
				access, _ := f.register(t)
				_, err = f.ConfirmPassword(ctx, "client", access, marker)
			} else {
				_, err = f.Attempt(ctx, "client", "user@example.com", marker)
			}
		case "TwoFactorProvider", "Google2FaTotpProvider":
			if method == "otpauthUri" {
				var uri string
				marker, uri, err = f.cfg.OTP.Generate("Test", "user@example.com")
				if err != nil || marker == "" || !strings.Contains(uri, marker) {
					t.Fatal("invalid provisioning fixture")
				}
				input = Enrollment{URI: uri}
			} else if param == "secret" {
				input = Enrollment{URI: "otpauth://totp/test?secret=" + marker}
				_, err = f.cfg.OTP.Validate(marker, "123456", f.nowAt)
			} else {
				input = Challenge{Code: marker}
				_, err = f.cfg.OTP.Validate("JBSWY3DPEHPK3PXP", marker, f.nowAt)
			}
		default:
			t.Fatalf("unmapped sensitive argument %s.%s.%s", class, method, param)
		}
	}
	var out bytes.Buffer
	fmt.Fprintf(&out, "%s %v %+v %#v %v %+v %#v", input, input, input, input, err, err, err)
	slog.New(slog.NewJSONHandler(&out, nil)).Error("credential boundary", "input", input, "err", err)
	return strings.Contains(out.String(), `"input":"[REDACTED]"`) && !strings.Contains(out.String(), marker)
}
