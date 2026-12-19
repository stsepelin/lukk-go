//go:build integration

package lukk

import (
	"encoding/base64"
	"testing"
)

func TestPasskeyChallengeWireFormat(t *testing.T) {
	t.Parallel()
	f := setup(t, keyConfig)
	_, access, proof := keyAccount(t, f)
	seen := map[string]bool{}
	for range 2 {
		registration, err := f.StartPasskeyRegistration(t.Context(), access, proof)
		if err != nil {
			t.Fatal(err)
		}
		login, err := f.StartPasskeyLogin(t.Context(), "client")
		if err != nil {
			t.Fatal(err)
		}
		step, err := f.StartPasskeyConfirmation(t.Context(), "client", access)
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range [][]byte{registration.Challenge, login.Options.Challenge, step.Options.Challenge} {
			encoded := base64.RawURLEncoding.EncodeToString(raw)
			if len(raw) != 16 || len(encoded) != 22 || seen[encoded] {
				t.Fatalf("expected a fresh 128-bit challenge, got %d bytes", len(raw))
			}
			seen[encoded] = true
		}
	}
}
