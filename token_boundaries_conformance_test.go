//go:build integration && conformance

package lukk

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Run the actual sibling verifier with the same signed tokens and a fixed
// clock. Keep all test tokens and key material on the process pipes.
func TestPHPTokenBoundaries(t *testing.T) {
	t.Parallel()
	const now = 1700000000
	cfg := testConfig()
	cfg.NoLeeway = true
	cfg.Leeway = 0
	s, err := configure(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return time.Unix(now, 900000000) }
	cases := map[string]jwt.MapClaims{
		"fractional expiry":             {"exp": now + 0.25},
		"fractional expiry as string":   {"exp": "1700000000.25"},
		"integer expiry":                {"exp": now},
		"past fraction":                 {"exp": now - 0.1},
		"future fraction":               {"exp": now + 1.1},
		"fractional start":              {"nbf": now + 0.5},
		"future start":                  {"nbf": now + 1.5},
		"padded date":                   {"exp": "  +01700000001.5\t"},
		"exponent":                      {"exp": "1700000001.e0"},
		"fraction without leading zero": {"iat": ".75"},
		"embedded whitespace":           {"iat": "10 20"},
		"underscore":                    {"iat": "1_0"},
		"hexadecimal":                   {"iat": "0x1p0"},
		"overflow":                      {"exp": "1e9999"},
		"infinity":                      {"exp": "Inf"},
		"nan":                           {"iat": "NaN"},
		"high surrogate":                {"custom": json.RawMessage(`"\ud800"`)},
		"low surrogate":                 {"custom": json.RawMessage(`"\udf00"`)},
		"paired surrogates":             {"custom": json.RawMessage(`"\ud83d\ude00"`)},
		"escaped literal":               {"custom": json.RawMessage(`"\\ud800"`)},
	}
	tokens := map[string]string{}
	for name, fields := range cases {
		tokens[name] = signBoundaryToken(t, s, name, fields)
	}
	for _, tc := range tokenHeaderCases() {
		tokens["header "+tc.name] = signHeaderFixture(t, s, tc.header)
	}
	methods := map[string][]string{}
	for _, tc := range methodBoundaryCases() {
		methods[tc.name] = tc.methods
	}
	records := []string{
		`["pwd","\ud800"]`, `["pwd","\udfff"]`,
		`{"amr":["pwd","\ud800"],"auth_time":23}`, `{"amr":["pwd","\udfff"],"auth_time":23}`,
		`{"amr":["pwd","\ud83d\ude00"],"auth_time":23}`, `{"amr":["\\ud800"],"auth_time":23}`,
		`{"amr":["mfa"],"auth_time":23,"note":"\udc00"}`,
	}
	input, err := json.Marshal(object{"records": records, "now": now, "tokens": tokens, "methods": methods, "config": object{
		"issuer": s.cfg.Issuer, "audience": []string{s.cfg.Audience}, "algorithm": "HS256", "leeway": 0, "secret": string(cfg.SigningKey.([]byte)),
	}})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "php", "-r", `
require "../lukk/vendor/autoload.php";
$input = json_decode(stream_get_contents(STDIN), true, flags: JSON_THROW_ON_ERROR);
Firebase\JWT\JWT::$timestamp = $input['now'];
$denies = new class implements Lukk\Contracts\Denylist {
    public function revokeJti(string $jti, int $ttlSeconds): void {}
    public function revokeFamily(string $familyId, int $ttlSeconds): void {}
    public function has(string $type, string $id): bool { return false; }
    public function hasAny(array $types): bool { return false; }
};
$verifier = new Lukk\Tokens\Jwt\FirebaseTokenVerifier($input["config"], $denies);
echo json_encode([
   "records" => array_map(fn ($row) => Lukk\Support\SessionAuthentication::decode($row)->encode() ?? "", $input["records"]),
   "tokens" => array_map(fn ($token) => $verifier->verify($token) !== null, $input["tokens"]),
   "methods" => array_map(fn ($amr) => Lukk\Actions\StartSession::encodeAmr($amr) !== null, $input["methods"]),
], JSON_THROW_ON_ERROR);
`)
	cmd.Stdin = bytes.NewReader(input)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal("PHP verifier failed", err)
	}
	var expected struct {
		Tokens, Methods map[string]bool
		Records         []string
	}
	if err = json.Unmarshal(out, &expected); err != nil {
		t.Fatal(err)
	}
	for name, raw := range tokens {
		if valid, ok := expected.Tokens[name]; !ok || (s.parse(raw) != nil) != valid {
			t.Errorf("%s: PHP accepts = %v, present = %v", name, valid, ok)
		}
	}
	for name, list := range methods {
		_, accepted := methodsForStorage(list)
		if valid, ok := expected.Methods[name]; !ok || accepted != valid {
			t.Errorf("%s: PHP accepts = %v, present = %v", name, valid, ok)
		}
	}
	if len(expected.Records) != len(records) {
		t.Fatal("missing PHP authentication records")
	}
	for i, record := range records {
		if goValue := DecodeSessionAuthentication(record).Encode(); goValue != expected.Records[i] {
			t.Errorf("record %d: Go encoded %q, PHP encoded %q", i, goValue, expected.Records[i])
		}
	}
	t.Logf("Compared %d PHP verifier decisions, %d method lists and %d session records", len(tokens), len(methods), len(records))
}
