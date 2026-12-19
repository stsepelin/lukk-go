//go:build integration

package lukk

import (
	"slices"
	"strings"
	"testing"

	"go.laravel.com/db"
)

func TestOpaqueSessionMethods(t *testing.T) {
	t.Parallel()
	checkOpaqueSessionMethods(t, setup(t, nil).db)
}

// Exercise the native family's bounded AMR column on every SQL dialect.
// Neither spaces nor an embedded NUL can be used as evidence of another factor.
func checkOpaqueSessionMethods(t *testing.T, d *db.DB) {
	t.Helper()
	ctx := t.Context()
	cfg := testConfig()
	cfg.RateMultiplier = 100
	cfg.TwoFactor = true
	cfg.EncryptionKey = []byte(secret()[:32])
	s, err := NewWithDatabase(d, cfg)
	if err != nil {
		t.Fatal(err)
	}
	input := Registration{Name: "AMR", Email: "opaque-methods@example.test", Password: "password", PasswordConfirmation: "password"}
	result, err := s.Register(ctx, "client", input)
	if err != nil || result.Pair == nil {
		t.Fatal("registration", err)
	}
	p, err := s.ClaimSession(ctx, result.Pair.AccessToken)
	if err != nil || p == nil {
		t.Fatal("account", err)
	}
	if _, err := db.Exec(d.Context(ctx), "UPDATE lukk_users SET confirmed=?,totp=? WHERE id=?", s.now().Unix(), []byte("sealed"), p.ID); err != nil {
		t.Fatal(err)
	}
	part := strings.Repeat("x", 64)
	for _, tc := range []struct {
		name    string
		methods []string
		recent  bool
	}{
		{"opaque", []string{"pwd mfa", "pwd\tmfa", "\v\f", "otp\u00a0mfa", "a\x00b", "a/b", "é", `["mfa"]`}, false},
		{"at limit", []string{part, part, part, " " + strings.Repeat("z", 50)}, false},
		{"literal", []string{`["mfa"]`}, false},
		{"multiple factors", []string{"custom method", "otp", "mfa"}, true},
		{"legacy", []string{"pwd", "otp", "mfa"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair, err := s.StartSessionWith(ctx, p.ID, SessionOptions{Methods: tc.methods})
			if err != nil {
				t.Fatal(err)
			}
			successor, err := s.RotateRefreshToken(ctx, pair.RefreshToken)
			if err != nil {
				t.Fatal(err)
			}
			var family string
			for _, token := range []string{pair.AccessToken, successor.AccessToken} {
				c, err := s.Verify(ctx, token)
				if err != nil || c == nil || !slices.Equal(c.AMR, tc.methods) {
					t.Fatal("lost authentication methods", err)
				}
				if family != "" && c.Family != family {
					t.Fatal("family changed")
				}
				family = c.Family
				proof, err := s.ConfirmPassword(ctx, "client", token, "password")
				if tc.recent {
					if err != nil || proof == "" {
						t.Fatal("explicit MFA lost", err)
					}
				} else {
					requireRefusal(t, err, 422, "password")
				}
			}
			data, err := s.ExportAccount(ctx, p.Subject)
			if err != nil {
				t.Fatal(err)
			}
			count := 0
			for _, row := range data["sessions"].([]object) {
				if row["session"] != family {
					continue
				}
				count++
				if methods, ok := row["amr"].([]string); !ok || !slices.Equal(methods, tc.methods) {
					t.Fatal("export changed methods")
				}
			}
			if count != 2 {
				t.Fatalf("got %d exported tokens, want two", count)
			}
		})
	}
}
