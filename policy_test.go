package lukk

import (
	"strings"
	"testing"
	"time"
)

func TestRotationPolicy(t *testing.T) {
	t.Parallel()
	rotated := int64(100)
	for _, tc := range []struct {
		name         string
		now, expires int64
		consumed     *int64
		revoked      bool
		want         string
	}{
		{"fresh", 110, 200, nil, false, ""},
		{"grace includes final second", 130, 200, &rotated, false, ""},
		{"replay after grace", 131, 200, &rotated, false, "reuse"},
		{"expired replay cannot revoke", 131, 130, &rotated, false, "expired"},
		{"revocation takes precedence", 131, 130, &rotated, true, "revoked"},
		{"revoked during grace", 110, 200, &rotated, true, "revoked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := rotationFailure(tc.now, tc.expires, tc.consumed, tc.revoked, 30); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestGrants(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, grant, required string
		want                  bool
	}{
		{"global", "*", "orders.read", true},
		{"empty", "*", "", false},
		{"namespace", "orders.*", "orders.read", true},
		{"bare namespace", "orders.*", "orders", false},
		{"literal", "orders.read", "orders.*", false},
		{"case sensitive", "orders.read", "Orders.read", false},
		{"empty pinned", "", "lukk.account", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if Can([]string{tc.grant}, tc.required) != tc.want {
				t.Fatal("unexpected authorization result")
			}
		})
	}
	for _, bad := range []string{"a b", "a,b", "\x00", "é", "a\\b", "a\"b", strings.Repeat("x", 129)} {
		if _, err := scope([]string{bad}); err == nil {
			t.Errorf("accepted invalid grant %q", bad)
		}
	}
}

func TestScopeBoundaries(t *testing.T) {
	if rotationFailure(10, 10, nil, false, 0) != "" {
		t.Fatal("expiry second must be inclusive")
	}
	if !Can([]string{"orders.read"}, "orders.read") || Can([]string{"orders"}, "orders.read") || Can([]string{"orders.*"}, "payments.read") {
		t.Fatal("exact and namespace matching")
	}
	if v, err := scope([]string{"a", "a", "", "!", "~", "b"}); err != nil || v != "a ! ~ b" {
		t.Fatal(v, err)
	}
	var grants []string
	for i := range 16 {
		grants = append(grants, strings.Repeat(string(rune('a'+i)), 127))
	}
	grants[0] += "x"
	if v, err := scope(grants); err != nil || len(v) != 2048 {
		t.Fatal(len(v), err)
	}
	if _, err := scope(append(grants, "z")); err == nil {
		t.Fatal("oversized scope")
	}
}

func TestGrantBinding(t *testing.T) {
	empty, read := "", "read"
	for _, tc := range []struct {
		stored *string
		pin    bool
		scope  string
		want   bool
	}{
		{nil, false, "read", true}, {nil, true, "", false},
		{&empty, true, "", true}, {&empty, false, "", false}, {&empty, true, "read", false},
		{&read, true, "read", true}, {&read, true, "write", false}, {&read, false, "read", false},
	} {
		if matchesGrant(tc.stored, tc.pin, tc.scope) != tc.want {
			t.Errorf("unexpected grant match for %+v", tc)
		}
	}
}

func TestClaimBoundaries(t *testing.T) {
	if claimExpired(10, 20, 10, false, false) || !claimExpired(10, 21, 10, false, false) {
		t.Fatal("inclusive window")
	}
	if claimExpired(10, 21, 0, false, false) || claimExpired(10, 21, 10, true, false) || claimExpired(10, 21, 10, false, true) {
		t.Fatal("exempt session expired")
	}
}

func TestLockoutBoundaries(t *testing.T) {
	at := int64(10)
	deadline := time.Unix(20, 0)
	if lockoutActive(nil, deadline, 10) || !lockoutActive(&at, time.Unix(19, 0), 10) || !lockoutActive(&at, deadline, 10) || lockoutActive(&at, deadline.Add(time.Nanosecond), 10) || !lockoutActive(&at, deadline, 0) {
		t.Fatal("wrong lockout window")
	}
}

func TestLoginBinding(t *testing.T) {
	hash := []byte("hash")
	if !loginMatches(1, 1, 0, nil, nil) || loginMatches(1, 2, 1, hash, hash) {
		t.Fatal("custom user mismatch")
	}
	if !loginMatches(1, 0, 1, hash, hash) || loginMatches(1, 0, 2, hash, hash) || loginMatches(1, 0, 1, nil, nil) || loginMatches(1, 0, 1, hash, []byte("changed")) {
		t.Fatal("password user mismatch")
	}
}

func TestNumericSubjects(t *testing.T) {
	for _, s := range []string{"0", "-1", "1.0", "+1", "01", " 1", "1 ", "9223372036854775808", "a", ""} {
		if id, err := numericSubject(s); id != 0 || err == nil {
			t.Errorf("invalid ID accepted %q", s)
		}
	}
	if id, err := numericSubject("1"); id != 1 || err != nil {
		t.Fatal("smallest ID", id, err)
	}
	if id, err := numericSubject("9223372036854775807"); id != 9223372036854775807 || err != nil {
		t.Fatal("largest ID", id, err)
	}
}

func TestAbilityDiagnostics(t *testing.T) {
	for _, tc := range []struct{ name, want string }{
		{"orders.read admin", `lukk ability "orders.read admin" is not a valid scope token (RFC 6749 §3.3)`},
		{"read\n", `"read\n" is not a valid scope token`},
		{"a,b", `"a,b" may not contain a comma: the ability middleware uses it to separate a list`},
		{"\xff", "lukk ability  is not a valid scope token"},
		{"a/ä", `"a\/\u00e4" is not a valid scope token`},
		{strings.Repeat("x", 129), `…" (truncated) is 129 bytes, over the 128-byte limit.`},
		{" " + strings.Repeat("a", 117), `" ` + strings.Repeat("a", 117) + `" is not a valid scope token`},
		{" " + strings.Repeat("a", 118), `" ` + strings.Repeat("a", 118) + `…" (truncated) is not a valid scope token`},
		{strings.Repeat("a", 200) + " ", `"` + strings.Repeat("a", 119) + `…" (truncated) is not a valid scope token`},
	} {
		_, err := scope([]string{"private", tc.name})
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.ContainsAny(err.Error(), "\n\r") || strings.Contains(err.Error(), "private") {
			t.Errorf("want %q, got %v", tc.want, err)
		}
	}
	var grants []string
	for i := range 20 {
		grants = append(grants, strings.Repeat(string(rune('a'+i)), 105))
	}
	_, err := scope(append(grants, grants...))
	if err == nil || !strings.Contains(err.Error(), "20 abilities totalling 2119 bytes, over the 2048-byte scope limit") || !strings.Contains(err.Error(), "orders.*") {
		t.Fatal(err)
	}
}
