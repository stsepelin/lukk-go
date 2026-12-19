package lukk

import (
	"slices"
	"strings"
	"testing"
)

func TestAuthenticationMethodBounds(t *testing.T) {
	t.Parallel()
	part := strings.Repeat("x", 64)
	atLimit := []string{part, part, part, strings.Repeat("z", 51)}
	if value, ok := methodsForStorage(atLimit); !ok || value != strings.Join(atLimit, " ") || !slices.Equal(storedMethods(value), atLimit) {
		t.Fatal("refused exactly 256 JSON bytes")
	}
	for _, invalid := range [][]string{
		{""}, {part + "x"}, {part, part, part, atLimit[3] + "x"}, {"x\xff"}, make([]string, 65),
	} {
		if _, ok := methodsForStorage(invalid); ok {
			t.Errorf("accepted %q", invalid)
		}
	}
	for _, invalid := range []string{"", "\t", "\t\"mfa\"", "\t\":", "\t\"pwd mfa\",1", "\t" + strings.Repeat("x", 255), "pwd  mfa", "pwd\nmfa", "pwd\u2003mfa", "pwd " + part + "x", strings.Repeat("mfa ", 65)} {
		if storedMethods(invalid) != nil {
			t.Errorf("accepted stored %q", invalid)
		}
	}
}

func TestSessionAuthentication(t *testing.T) {
	t.Parallel()
	prefix := "{\"auth_time\":5"
	bound := prefix + strings.Repeat(" ", 320-len(prefix)-1) + "}"
	for _, tc := range []struct{ raw, want string }{
		{bound, `{"auth_time":5}`}, {" " + bound, ""},
		{`{"auth_time":0}`, `{"auth_time":0}`},
		{`{"auth_time":1760000000}`, `{"auth_time":1760000000}`},
		{`{"auth_time":-1}`, ""}, {`{"auth_time":"5"}`, ""}, {`{"auth_time":1.5}`, ""},
		{`{"auth_time":null}`, ""}, {`{"auth_time":true}`, ""},
		{`["pwd","otp","mfa"]`, `{"amr":["pwd","otp","mfa"]}`},
		{`{"amr":{"a":"pwd"},"auth_time":5}`, `{"auth_time":5}`},
		{`{"amr":["pwd",7],"auth_time":0}`, `{"auth_time":0}`},
		{`{"amr":["pwd"],"auth_time":"10"}`, `{"amr":["pwd"]}`},
		{`{"amr":["pwd","mfa"],"auth_time":7}`, `{"amr":["pwd","mfa"],"auth_time":7}`},
		{"5", ""}, {"null", ""}, {"", ""}, {"[]", ""}, {`[""]`, ""},
		{strings.Repeat(" ", 250) + `["pwd"]`, ""},
		{"[\"\xff\"]", ""},
	} {
		got := DecodeSessionAuthentication(tc.raw)
		if got.Encode() != tc.want {
			t.Errorf("decode(%q) encoded as %q, want %q", tc.raw, got.Encode(), tc.want)
		}
	}
	invalid := SessionAuthentication{Methods: []string{strings.Repeat("a", 65)}, AuthTime: new(int64(-1))}
	if invalid.Encode() != "" || sessionAuthentication(nil, "pwd", -1).AuthTime != nil {
		t.Fatal("invalid authentication evidence survived encoding")
	}
}

func sessionRecords() []string {
	part := strings.Repeat("x", 64)
	return []string{
		"", "5", "null", "[]", "{}", "bad", `["pwd","otp","mfa"]`,
		`{"amr":["pwd"],"auth_time":0}`, `{"auth_time":1760000000}`, `{"auth_time":-1}`,
		`{"auth_time":"5"}`, `{"auth_time":1.5}`, `{"auth_time":null}`, `{"auth_time":false}`,
		`{"amr":["pwd",7],"auth_time":12}`, `{"amr":[""],"auth_time":5}`,
		`["pwd mfa"]`, `["pwd","a/b","a<b>&","é","👋","\t","x\\y","\""]`,
		`{"amr":{"0":"pwd","1":"otp"}}`, `{"0":"pwd"}`, `{"amr":{"1":"mfa","0":"pwd"}}`,
		`{"amr":{"0":7}}`, `{"amr":{"role":"mfa"},"auth_time":5}`,
		`["` + part + `"]`, `["` + part + `x"]`,
		`["` + strings.Repeat(part+`","`, 3) + strings.Repeat("z", 51) + `"]`,
		`["` + strings.Repeat(part+`","`, 3) + strings.Repeat("z", 52) + `"]`,
		`["` + strings.Repeat("é", 30) + `","` + strings.Repeat("é", 20) + `"]`,
		`["` + strings.Repeat("/", 64) + `","` + strings.Repeat("/", 64) + `"]`,
	}
}

func TestSessionRecordRoundTrip(t *testing.T) {
	t.Parallel()
	for _, raw := range sessionRecords() {
		a := DecodeSessionAuthentication(raw)
		if a.Encode() != DecodeSessionAuthentication(a.Encode()).Encode() {
			t.Fatal("unstable record encoding", raw)
		}
	}
	if got := DecodeSessionAuthentication(`["pwd mfa"]`); !slices.Equal(got.Methods, []string{"pwd mfa"}) {
		t.Fatal("one opaque method became multiple methods")
	}
	if got := DecodeSessionAuthentication(`{"amr":`); got.Encode() != "" {
		t.Fatal("invalid record")
	}
	if got := DecodeSessionAuthentication(`{"amr":{"0":"pwd","1":"otp"}}`); !slices.Equal(got.Methods, []string{"pwd", "otp"}) {
		t.Fatal("ordered list not recognized")
	}
	if got := DecodeSessionAuthentication(`{"amr":{"1":"mfa","0":"pwd"}}`); got.Methods != nil {
		t.Fatal("unordered object became a grant")
	}
}

func TestIndexedSessionAuthentication(t *testing.T) {
	for input, method := range map[string]string{
		`{"0":"pwd"}`:               "pwd",
		`{"0":"pwd","amr":["otp"]}`: "otp",
		`{"0":"pwd","auth_time":0}`: "",
	} {
		a := DecodeSessionAuthentication(input)
		if method == "" {
			if a.AuthTime == nil || *a.AuthTime != 0 || len(a.Methods) != 0 {
				t.Fatal(input, a)
			}
		} else if len(a.Methods) != 1 || a.Methods[0] != method {
			t.Fatal(input, a)
		}
	}
	if a := sessionAuthentication(nil, "pwd", 0); a.AuthTime == nil || *a.AuthTime != 0 {
		t.Fatal(a)
	}
}

func TestRecentMFATimestamps(t *testing.T) {
	q := request{Server: &Server{}, now: 2, claims: &claims{AMR: []string{"mfa"}}}
	q.cfg.MFAMaxAge = 30
	q.claims.AuthTime = -1
	if q.recentMFA() {
		t.Fatal("negative authentication time")
	}
	for _, tc := range []struct {
		at, stored, created int64
		want                bool
	}{
		{0, 0, 1, true}, {1, 1, 1, true}, {1, 0, 1, false}, {2, 2, 1, false}, {1, -1, 1, false},
	} {
		q.claims.AuthTime = tc.at
		record := SessionAuthentication{AuthTime: &tc.stored}.Encode()
		q.f = &family{AuthenticationJSON: &record, Created: tc.created}
		if q.recentMFA() != tc.want {
			t.Fatal(tc)
		}
	}
}

func TestExactMethodListLimits(t *testing.T) {
	t.Parallel()
	if got := phpJSONPrefix("\u0080\uffff", 256); got != `"\u0080\uffff"` {
		t.Fatal(got)
	}
	methods := strings.Split(strings.Repeat("x ", 62)+"x", " ")
	if got := encodeMethodList(methods); len(got) != 253 {
		t.Fatalf("63 methods encoded to %d bytes", len(got))
	}
	part := strings.Repeat("x", 64)
	list := []string{part, part, part, strings.Repeat("y", 50) + " "}
	encoded := encodeMethodList(list)
	if len(encoded) != 256 || !slices.Equal(DecodeSessionAuthentication(encoded).Methods, list) {
		t.Fatal("legacy list at the JSON byte limit")
	}
	stored, ok := methodsForStorage(list)
	if !ok || len(stored) != 255 || !slices.Equal(storedMethods(stored), list) {
		t.Fatal("opaque list at storage limit")
	}
}
