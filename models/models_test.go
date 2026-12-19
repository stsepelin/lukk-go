package models

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestUserAuthContract(t *testing.T) {
	t.Parallel()
	user := User{ID: 42, Password: []byte("private"), Handle: "private", Scope: "private", ProviderKey: new("private")}
	if user.AuthIdentifier() != "42" || user.AuthPassword() != "private" || user.AuthRememberToken() != "" || user.EmailForVerification() != "" || user.HasVerifiedEmail() {
		t.Fatal("unexpected default auth fields")
	}
	user.Email = new("user@example.test")
	user.ProviderVerified = true
	if user.EmailForVerification() != *user.Email || !user.HasVerifiedEmail() {
		t.Fatal("host verification lost")
	}
	user.ProviderVerified = false
	user.Verified = new(int64)
	if !user.HasVerifiedEmail() {
		t.Fatal("verification at epoch lost")
	}
	raw, err := json.Marshal(user)
	if err != nil || strings.Contains(string(raw), "private") || strings.Contains(string(raw), "cHJpdmF0ZQ") {
		t.Fatal("user exposed private state", err)
	}
}

func TestModelStorageMetadata(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		model   interface{ TableName() string }
		primary string
	}{
		{"lukk_users", User{}, ""},
		{"lukk_families", Family{}, ""},
		{"lukk_tokens", RefreshToken{}, "digest"},
		{"lukk_credentials", Passkey{}, ""},
		{"lukk_challenges", Challenge{}, "digest"},
		{"lukk_lockouts", Lockout{}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.model.TableName(); got != tc.name {
				t.Errorf("table = %q", got)
			}
			if tc.primary != "" {
				key, ok := tc.model.(interface{ PrimaryKey() string })
				if !ok || key.PrimaryKey() != tc.primary {
					t.Error("wrong primary key")
				}
			}
		})
	}
}

func TestSessionSerialization(t *testing.T) {
	t.Parallel()
	for _, row := range []any{
		Family{ID: "family", Scope: new("private-grant"), AMR: "private-method"},
		SessionRecord{ID: "family", AMR: "private-method"},
		RefreshToken{Family: "family", Digest: []byte("private")},
	} {
		raw, err := json.Marshal(row)
		if err != nil || !strings.Contains(string(raw), "family") || strings.Contains(string(raw), "private") || strings.Contains(string(raw), "cHJpdmF0ZQ") {
			t.Fatalf("%T has incorrect public metadata: %v", row, err)
		}
	}
}
