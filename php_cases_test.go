//go:build integration && conformance

package lukk

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stsepelin/lukk-go/internal/settings"
	"github.com/stsepelin/lukk-go/models"
	"go.laravel.com/validation"
)

// TestPHPCaseReplay checks the actual calls made by the original Pest suite.
// A case with observations is not necessarily fully translated. In particular,
// a matching input policy doesn't establish equivalence of the enclosing action.
func TestPHPCaseReplay(t *testing.T) {
	dir := os.Getenv("LUKK_CASES")
	if dir == "" {
		t.Skip("run scripts/compare-cases.sh to collect the original Pest inputs")
	}
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	cases := map[string]map[string]int{}
	inventory := map[string]int{}
	// Pest adds a full stop to the end of the printed list. It isn't
	// part of the final method name reported by the running test.
	names := strings.TrimSuffix(strings.TrimRight(string(read("names")), "\r\n"), ".")
	for line := range strings.Lines(names) {
		id, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), " - ")
		if !ok {
			continue
		}
		if _, ok := cases[id]; ok {
			t.Fatalf("duplicate Pest case %s", id)
		}
		cases[id] = map[string]int{}
		inventory[pestFile(id)]++
	}
	var report struct {
		Suite struct {
			Tests      int `xml:"tests,attr"`
			Assertions int `xml:"assertions,attr"`
			Skipped    int `xml:"skipped,attr"`
			Errors     int `xml:"errors,attr"`
			Failures   int `xml:"failures,attr"`
		} `xml:"testsuite"`
	}
	if err := xml.Unmarshal(read("junit.xml"), &report); err != nil {
		t.Fatal(err)
	}
	s := report.Suite
	if len(cases) == 0 || len(cases) != s.Tests || s.Skipped+s.Errors+s.Failures != 0 {
		t.Fatalf("listed %d Pest cases, report %+v", len(cases), s)
	}
	checkPHPInventoryCounts(t, inventory)
	observations := map[string]int{}
	f := setup(t, nil)
	windows := map[string]int64{}
	lines := bufio.NewScanner(bytes.NewReader(read("cases.jsonl")))
	for lines.Scan() {
		parts := probeRead[[]json.RawMessage](t, lines.Bytes())
		if len(parts) != 4 {
			t.Fatal("invalid observation")
		}
		id, op := probeRead[string](t, parts[0]), probeRead[string](t, parts[1])
		if _, ok := cases[id]; !ok {
			t.Fatalf("observation without matching Pest case %q", id)
		}
		compareObservation(t, f, windows, id, op, parts[2], parts[3])
		observations[op]++
		cases[id][op]++
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	const required = `
        encode decode encodeAmr decodeAmr window leeway normalizeIp normalize
        fromArray fromScope toScope can canAny canAll validate secure name ttlMinutes expiresAt
        defaultGuard usernameField usesAbilities enforcesTwoFactor password passkey
        withOneTimePassword seconds setSize hasUsablePassword
        guardErase guardSessions guardLocks guardKeys guardLookup guardDuplicate
        guardIsolation guardNames guardPolicy guardProvider guardActingAs guardSecurity guardLockout guardSubject cliSecret cliKeygen cliPrune cliRelease
        defaults sessionPolicy accountPolicy
        suiteLayout logoutGate malformedRecovery tokenlessLevel retryWindow retryHeader customChallenge guestGate storedGrant
        plainGate plainResend verificationLookups missingVerifier
        sensitive rotationTrace queuedEvent queuedListener
        otpGenerate otpProvision otpVerify otpDisable
        registrationRace registrationConflict response.Login response.Refresh response.Logout userResource verifyResponse
        lockout.attempts lockout.locked lockout.recordFailure lockout.release lockout.availableIn
        lockout.forget lockout.summariesForSubjects lockout.prune
        pkRecord pkCounter pkDelete pkProjection pkDuplicate pkPrune pkChallenges pkCeremony
        pkNonce pkRedemption tokenVerify tokenMint tokenJWKS tokenKey resolve publicSources missingActive`
	for _, op := range strings.Fields(required) {
		if observations[op] == 0 {
			t.Errorf("missing observations for %s", op)
		}
	}
	total, observed := 0, 0
	unmatched := map[string]bool{}
	var rows strings.Builder
	rows.WriteString("pest_case\tcompared_operations\n")
	for _, id := range slices.Sorted(maps.Keys(cases)) {
		checks := cases[id]
		if len(checks) > 0 {
			observed++
		}
		ops := strings.Join(slices.Sorted(maps.Keys(checks)), ",")
		if ops == "" {
			ops = "-"
			unmatched[id] = true
		}
		fmt.Fprintf(&rows, "%s\t%s\n", id, ops)
	}
	for _, n := range observations {
		total += n
	}
	paired, phpOnly := checkRuntimeCases(t, unmatched)
	t.Logf("%d Pest cases, %d assertions, %d Go comparisons from %d cases, %d paired runtime cases, %d PHP only", s.Tests, s.Assertions, total, observed, paired, phpOnly)
	t.Logf("Compared calls by operation: %v", observations)
	if t.Failed() {
		return
	}
	const index = "testdata/php-cases.tsv"
	if os.Getenv("LUKK_UPDATE_CASES") == "1" {
		if err := os.WriteFile(index, []byte(rows.String()), 0644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(index)
	if err != nil {
		t.Fatal(err)
	}
	if rows.String() != string(want) {
		t.Error("Pest cases or compared operations changed. Inspect LUKK_CASE_REPORT and review the diff before running scripts/compare-cases.sh --update")
	}
	if out := os.Getenv("LUKK_CASE_REPORT"); out != "" {
		if err := os.WriteFile(out, []byte(rows.String()), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

// Sort object keys on both sides, including results produced by Go structs.
// Strings containing serialized JSON still compare byte-for-byte.
func compareObservation(t *testing.T, f *fixture, windows map[string]int64, id, op string, raw, expected json.RawMessage) {
	t.Helper()
	result := probeEvaluate(t, f, windows, op, raw)
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	canonical := func(raw json.RawMessage) []byte {
		data, err := json.Marshal(probeRead[any](t, raw))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	got, want := canonical(encoded), canonical(expected)
	if !bytes.Equal(got, want) {
		t.Errorf("%s %s: Go %.500s PHP %.500s", id, op, got, want)
	}
}

func probeRead[T any](t *testing.T, data []byte) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func probeEvaluate(t *testing.T, f *fixture, windows map[string]int64, op string, raw json.RawMessage) any {
	t.Helper()
	var args []json.RawMessage
	if raw[0] == '[' {
		args = probeRead[[]json.RawMessage](t, raw)
	}
	number := func(v any, fallback int64) int64 { return settings.Integer(fmt.Sprint(v), fallback) }
	nullable := func(s string) any {
		if s == "" {
			return nil
		}
		return s
	}
	switch op {
	case "lockout.attempts":
		var row models.Lockout
		if err := f.row(t.Context(), "SELECT ?", probeRead[string](t, raw)).Scan(&row.Attempts); err != nil {
			t.Fatal(err)
		}
		return row.Attempts
	case "lockout.locked", "lockout.recordFailure", "lockout.release", "lockout.availableIn", "lockout.forget", "lockout.summariesForSubjects", "lockout.prune":
		return replayLockoutCase(t, op, raw)
	case "resolve":
		in := probeRead[struct {
			Zone      string
			Read, Now int64
		}](t, raw)
		loc, err := time.LoadLocation(in.Zone)
		if err != nil {
			t.Fatal(err)
		}
		return ResolveRotationTime(time.Unix(in.Read, 0).In(loc), time.Unix(in.Now, 0))
	case "sessionPolicy":
		return replaySessionPolicy(t, raw)
	case "defaults":
		return replayDefaultsCase(t, raw)
	case "accountPolicy":
		return replayAccountPolicy(t, raw)
	case "suiteLayout":
		return t.Run("suite layout", TestSuiteLayout)
	case "logoutGate", "malformedRecovery", "tokenlessLevel", "retryWindow", "retryHeader", "customChallenge", "guestGate", "storedGrant", "plainGate", "plainResend", "verificationLookups", "missingVerifier":
		return replayHTTPBoundary(t, op, raw)
	case "queuedEvent", "queuedListener":
		event := queuedAuthenticationEvents(t)[probeRead[EventKind](t, raw)]
		return []bool{event.restored, event.private}
	case "rotationTrace", "sensitive":
		return replayDiagnostics(t, op, raw)
	case "otpGenerate", "otpProvision", "otpVerify", "otpDisable":
		return replayFactorCase(t, op, raw)
	case "registrationRace":
		return replayRegistrationRace(t, raw)
	case "registrationConflict":
		return replayRegistrationConflict(t, raw)
	case "response.Login", "response.Refresh", "response.Logout", "userResource", "verifyResponse":
		return replayResponseCase(t, op, raw)
	case "cliSecret", "cliKeygen", "cliPrune", "cliRelease":
		return replayCommandCase(t, op, raw)
	case "guardLockout", "guardSubject", "guardSecurity", "guardActingAs", "guardIsolation", "guardNames", "guardPolicy", "guardProvider":
		return replayConfigCase(t, op, raw)
	case "pkCeremony", "pkRecord", "pkCounter", "pkDelete", "pkProjection", "pkDuplicate", "pkPrune", "pkChallenges":
		return replayPasskeyCase(t, op, raw)
	case "publicSources", "missingActive":
		return replayPublicSources(t, op, raw)
	case "tokenKey", "tokenVerify", "tokenMint", "tokenJWKS":
		return replayTokenCase(t, op, raw)
	case "pkNonce", "pkRedemption":
		return replayChallengeCase(t, op, raw)
	case "password":
		return []string{passwordMethod}
	case "passkey":
		return strings.Fields(passkeyMethods(probeRead[bool](t, raw)))
	case "withOneTimePassword":
		return withOneTimePassword(probeRead[[]string](t, raw))
	case "guardErase", "guardSessions", "guardLocks", "guardKeys", "guardLookup", "guardDuplicate":
		return replayGuardCase(t, op)
	case "hasUsablePassword":
		var provider UserProvider = DatabaseUsers{}
		if probeRead[bool](t, args[0]) {
			provider = struct{ UserProvider }{provider}
		}
		return usablePasskeyPassword(provider, []byte(probeRead[string](t, args[1])))
	case "setSize":
		return recoverySetSize(probeRead[int](t, raw))
	case "seconds":
		return number(probeRead[any](t, raw), 900)
	case "usernameField":
		c := testConfig()
		c.Identifier, _ = probeRead[any](t, raw).(string)
		server, err := configure(c)
		if err != nil {
			return nil
		}
		return server.UsernameField()
	case "defaultGuard":
		v := probeRead[any](t, raw)
		name, _ := v.(string)
		if n, ok := v.(float64); ok {
			name = fmt.Sprint(n)
		}
		return defaultGuardName(name)
	case "usesAbilities":
		c := testConfig()
		c.Abilities, _ = strconv.ParseBool(fmt.Sprint(probeRead[any](t, args[0])))
		if probeRead[bool](t, args[1]) {
			c.Hooks.AbilitiesUsing = func(context.Context, TokenContext) ([]string, error) { return nil, nil }
		}
		if err := c.defaults(); err != nil {
			t.Fatal(err)
		}
		return (&Server{cfg: c}).UsesAbilities()
	case "enforcesTwoFactor":
		rawFlag := fmt.Sprint(probeRead[any](t, raw))
		enabled, err := strconv.ParseBool(rawFlag)
		return (&Server{cfg: Config{DisableTwoFactor: err == nil && !enabled}}).EnforcesTwoFactor()
	case "secure", "name", "ttlMinutes", "expiresAt":
		c := testConfig()
		now := time.Unix(1, 0)
		var expires int64
		switch op {
		case "secure":
			if string(raw) != "null" {
				flag, _ := strconv.ParseBool(fmt.Sprint(probeRead[any](t, raw)))
				c.CookieSecure = &flag
			}
		case "name":
			c.CookieName = probeRead[string](t, args[0])
			c.CookieSecure = new(probeRead[bool](t, args[1]))
			c.Guard = probeRead[string](t, args[2])
			if c.Guard != probeRead[string](t, args[3]) {
				if err := c.inheritGuard(Config{}); err != nil {
					t.Fatal(err)
				}
			}
		case "ttlMinutes":
			c.RefreshTTL = 2592000
			if string(raw) != "null" {
				c.RefreshTTL = number(probeRead[any](t, raw), 0)
			}
		case "expiresAt":
			expires = probeRead[int64](t, args[0])
			now = time.Unix(probeRead[int64](t, args[1]), 0)
		}
		if err := c.defaults(); err != nil {
			t.Fatal(err)
		}
		q := request{Server: &Server{cfg: c, now: func() time.Time { return now }}}
		cookie := q.cookie("test", expires)
		switch op {
		case "secure":
			return cookie.Secure
		case "name":
			return cookie.Name
		case "ttlMinutes":
			if cookie.Expires.IsZero() {
				return 0
			}
			return int64(cookie.Expires.Sub(now) / time.Minute)
		default:
			if cookie.Expires.IsZero() {
				return nil
			}
			return cookie.Expires.Unix()
		}
	case "validate":
		return probeValidation(t, f, args)
	case "window":
		if n, ok := windows[string(raw)]; ok {
			return n
		}
		data := probeRead[object](t, raw)
		c := testConfig()
		c.AccessTTL = number(data["access_ttl"], 900)
		c.ClaimSeconds = max(0, number(data["claim_seconds"], 0))
		c.Leeway = number(data["leeway"], 5)
		c.NoLeeway = c.Leeway == 0
		server, err := configure(c)
		if err != nil {
			t.Fatal(err)
		}
		windows[string(raw)] = server.cfg.ClaimSeconds
		return server.cfg.ClaimSeconds
	case "leeway":
		c := testConfig()
		c.Leeway = number(probeRead[any](t, raw), 5)
		c.NoLeeway = c.Leeway == 0
		if err := c.defaults(); err != nil {
			t.Fatal(err)
		}
		return c.Leeway
	case "normalizeIp":
		ip := probeRead[string](t, args[0])
		if ip == "" {
			return ""
		}
		c := testConfig()
		c.IPv6Prefix = int(number(probeRead[any](t, args[1]), 64))
		if err := c.defaults(); err != nil {
			t.Fatal(err)
		}
		return callerAddress(ip, c.IPv6Prefix)
	case "normalize":
		id := string(probeRead[[]byte](t, raw))
		return base64.StdEncoding.EncodeToString([]byte(foldIdentifier(id)))
	case "can":
		return probeRead[Abilities](t, args[0]).Can(probeRead[string](t, args[1]))
	case "canAny", "canAll":
		a, required := probeRead[Abilities](t, args[0]), probeRead[[]string](t, args[1])
		if op == "canAny" {
			return a.CanAny(required...)
		}
		return a.CanAll(required...)
	case "fromArray":
		var abilities Abilities
		for _, value := range probeRead[[][]byte](t, raw) {
			abilities = append(abilities, string(value))
		}
		grant, err := abilities.Scope()
		if err != nil {
			return object{"error": err.Error()}
		}
		return object{"grant": append(Abilities{}, AbilitiesFromScope(grant)...)}
	case "fromScope":
		value, _ := probeRead[any](t, raw).(string)
		return append(Abilities{}, AbilitiesFromScope(value)...)
	case "toScope":
		grant, err := probeRead[Abilities](t, raw).Scope()
		if err != nil {
			t.Fatal(err)
		}
		return nullable(grant)
	case "encodeAmr":
		var list []string
		if json.Unmarshal(raw, &list) != nil {
			return nil
		}
		return nullable(encodeMethodList(list))
	case "decodeAmr":
		stored := probeRead[string](t, raw)
		if len(stored) > maxMethodsJSON {
			return nil
		}
		return decodeMethodList([]byte(strings.TrimSpace(stored)))
	case "decode":
		a := DecodeSessionAuthentication(probeRead[string](t, raw))
		return []any{a.Methods, a.AuthTime}
	case "encode":
		a := SessionAuthentication{Methods: probeRead[[]string](t, args[0]), AuthTime: probeRead[*int64](t, args[1])}
		return nullable(a.Encode())
	default:
		t.Fatalf("unrecognized PHP operation %q", op)
		return nil
	}
}

func probeValidation(t *testing.T, f *fixture, args []json.RawMessage) []string {
	t.Helper()
	form, field := probeRead[string](t, args[0]), probeRead[string](t, args[1])
	body := probeRead[object](t, args[2])
	identifier := probeRead[string](t, args[3])
	if raw := probeRead[[]byte](t, args[5]); raw != nil {
		body[identifier] = string(raw)
	}
	q := request{Server: f.Server, body: body, caller: "localhost"}
	var fields validation.Errors
	var err error
	switch form {
	case "Register":
		// The Pest provider contains an existing row for its uniqueness cases.
		reg := setup(t, func(c *Config) { c.Identifier = identifier })
		q.Server = reg.Server
		if probeRead[bool](t, args[4]) {
			value := body[identifier].(string)
			seedEmail := "seed@example.test"
			if identifier == "email" {
				seedEmail = value
			}
			_, err := reg.Register(t.Context(), "seed", Registration{Name: "Existing", Email: seedEmail, Username: value, Password: "password", PasswordConfirmation: "password"})
			if err != nil {
				t.Fatal(err)
			}
		}
		_, err = q.register(t.Context())
		var authErr *AuthError
		if errors.As(err, &authErr) {
			fields, err = authErr.Validation, nil
		}
	case "ChangePassword", "ConfirmPassword", "ResetPassword":
		fields, err = q.passwordErrors(t.Context(), map[string]string{"ChangePassword": "password", "ConfirmPassword": "confirm", "ResetPassword": "reset"}[form])
	case "Login":
		fields = q.validateLogin()
	case "ForgotPassword":
		q.validateEmail(&fields)
	case "PasskeyRegistration", "PasskeyAssertion":
		fields = q.validateCredential(form == "PasskeyRegistration")
	case "TwoFactorChallenge":
		fields = q.validateChallenge(true)
	default:
		t.Fatalf("unrecognized form %s", form)
	}
	if err != nil {
		t.Fatal(err)
	}
	return append([]string{}, fields.Messages(field)...)
}
