package lukk

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/stsepelin/lukk-go/models"
)

func TestCredentialDiagnostics(t *testing.T) {
	t.Parallel()
	const secret = "sensitive_value"
	fields := map[string]any{"password": secret}
	server := Server{cfg: Config{URLKey: secret, SigningKey: []byte(secret)}}
	pair := TokenPair{AccessToken: secret, RefreshToken: secret}
	for _, v := range []any{
		server, &server, AccessClaims{Scope: secret}, pair, &pair, VerifiedToken{Abilities: Abilities{secret}}, LoginResult{Pair: &pair, ChallengeToken: secret}, LoginCredentials{Fields: fields}, Challenge{Token: secret, Code: secret, RecoveryCode: secret},
		PasswordChange{CurrentPassword: secret}, PasswordReset{Token: secret}, Registration{Password: secret, Extra: fields},
		RegistrationInput{Fields: fields, NormalizedPassword: secret}, Enrollment{URI: secret, RecoveryCodes: []string{secret}}, PasskeyAssertion{Credential: fields},
		Config{SigningKey: secret}, Package{Default: Config{SigningKey: secret}}, JWTIssuer{SigningKey: secret},
		PHPUser{PasswordHash: secret}, PHPPasskey{EncryptedPublicKey: secret}, PHPSnapshot{Users: []PHPUser{{RecoveryHashes: []string{secret}}}},
		models.Family{AMR: secret, Scope: new(secret)}, models.SessionRecord{AMR: secret},
		models.User{Password: []byte(secret)}, models.Passkey{Credential: []byte(secret)}, models.Challenge{Payload: []byte(secret)}, models.RefreshToken{Digest: []byte(secret)},
	} {
		t.Run(fmt.Sprintf("%T", v), func(t *testing.T) {
			var out bytes.Buffer
			slog.New(slog.NewJSONHandler(&out, nil)).Info("test", "value", v)
			if fmt.Sprintf("%v %+v %#v", v, v, v) != "[REDACTED] [REDACTED] [REDACTED]" || !strings.Contains(out.String(), `"value":"[REDACTED]"`) {
				t.Fatal("sensitive value included in diagnostics")
			}
		})
	}
	if data, err := json.Marshal(JWTIssuer{SigningKey: secret}); err != nil || string(data) != "{}" {
		t.Fatal("issuer exposed signing material", err)
	}
	data, err := json.Marshal(pair)
	if err != nil || !bytes.Contains(data, []byte(`"refresh_token":"sensitive_value"`)) {
		t.Fatal("wire response changed", err)
	}
}
