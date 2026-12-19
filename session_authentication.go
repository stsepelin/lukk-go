package lukk

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const passwordMethod = "pwd"

func passkeyMethods(verified bool) string {
	if verified {
		return "pop user mfa"
	}
	return "pop user"
}

// A one-time code adds possession. Only a password first factor supplies
// a second category here. Never carry an earlier MFA marker through.
func withOneTimePassword(first []string) []string {
	methods := make([]string, 0, len(first)+2)
	for _, m := range first {
		if m != "mfa" {
			methods = append(methods, m)
		}
	}
	methods = append(methods, "otp")
	if slices.Contains(first, passwordMethod) {
		methods = append(methods, "mfa")
	}
	return methods
}

const (
	maxMethodBytes = 64
	maxMethodsJSON = 256
)

// Retain the existing space-delimited format for simple method names.
// A tab cannot begin a legacy record. For opaque names it marks a JSON
// list with the outer brackets removed, so even a 256-byte list fits in
// the existing VARCHAR(255). Older readers reject the tab instead of
// mistaking an embedded space for a second authentication factor.
const methodListPrefix = "\t"

func methodsForStorage(methods []string) (string, bool) {
	if len(methods) == 0 {
		return "", true
	}
	encoded := encodeMethodList(methods)
	if encoded == "" {
		return "", false
	}
	for _, method := range methods {
		if strings.IndexFunc(method, unicode.IsSpace) >= 0 || strings.ContainsRune(method, 0) {
			return methodListPrefix + encoded[1:len(encoded)-1], true
		}
	}
	return strings.Join(methods, " "), true
}

// Recheck a repository's output before minting a successor or exporting
// it. Accept only the exact representation the writer would have stored.
func storedMethods(stored string) []string {
	if len(stored) > maxMethodsJSON-1 {
		return nil
	}
	var methods []string
	if body, tagged := strings.CutPrefix(stored, methodListPrefix); tagged {
		methods = decodeMethodList(json.RawMessage("[" + body + "]"))
	} else {
		methods = strings.Split(stored, " ")
	}
	if canonical, ok := methodsForStorage(methods); !ok || canonical != stored {
		return nil
	}
	return methods
}

// SessionAuthentication carries the original sign-in evidence across
// rotations. An absent AuthTime is different from the Unix epoch.
type SessionAuthentication struct {
	Methods  []string `json:"amr,omitempty"`
	AuthTime *int64   `json:"auth_time,omitempty"`
}

// PHP's json_encode escapes slashes and writes non-ASCII runes as UTF-16
// escapes. These bytes count toward the limit, including surrogate pairs.
func encodeMethodList(list []string) string {
	// Even a list of one-byte methods needs four bytes per entry plus the last bracket.
	if len(list) == 0 || len(list) > (maxMethodsJSON-1)/4 {
		return ""
	}
	for _, m := range list {
		if m == "" || len(m) > maxMethodBytes || !utf8.ValidString(m) {
			return ""
		}
	}
	encoded := phpJSONPrefix(list, maxMethodsJSON)
	if len(encoded) > maxMethodsJSON {
		return ""
	}
	return encoded
}

// Encode returns the PHP repository representation. The empty string means
// nothing is known and can be stored as SQL NULL.
func (a SessionAuthentication) Encode() string {
	methods := encodeMethodList(a.Methods)
	if a.AuthTime != nil && *a.AuthTime < 0 {
		a.AuthTime = nil
	}
	if methods == "" && a.AuthTime == nil {
		return ""
	}
	// Keep the method list's exact escaping when including the timestamp.
	var fields []string
	if methods != "" {
		fields = append(fields, "\"amr\":"+methods)
	}
	if a.AuthTime != nil {
		fields = append(fields, "\"auth_time\":"+strconv.FormatInt(*a.AuthTime, 10))
	}
	return "{" + strings.Join(fields, ",") + "}"
}

// PHP decodes an object with consecutive numeric keys in source order as
// a list. A map would lose that ordering, so check the keys as we read.
func decodeMethodList(raw json.RawMessage) []string {
	var list []string
	if len(raw) > 0 && raw[0] == '{' {
		dec := json.NewDecoder(bytes.NewReader(raw))
		_, _ = dec.Token() // The caller already validated the JSON object.
		for dec.More() {
			key, _ := dec.Token()
			var method string
			if key != strconv.Itoa(len(list)) || dec.Decode(&method) != nil {
				return nil
			}
			list = append(list, method)
		}
	} else if jsonv2.Unmarshal(raw, &list) != nil {
		return nil
	}
	if encodeMethodList(list) == "" {
		return nil
	}
	return list
}

// DecodeSessionAuthentication reads a PHP repository record or its legacy
// bare method list. Neither malformed field invalidates the other one.
func DecodeSessionAuthentication(stored string) SessionAuthentication {
	var a SessionAuthentication
	if len(stored) > maxMethodsJSON+64 || !utf8.ValidString(stored) {
		return a
	}
	raw := strings.Trim(stored, " \r\n\t")
	if strings.HasPrefix(raw, "{") {
		var fields map[string]json.RawMessage
		// PHP rejects the entire record on malformed Unicode, even when
		// a lone surrogate is in an otherwise unused field.
		if jsonv2.Unmarshal([]byte(raw), &fields, jsontext.AllowDuplicateNames(true)) != nil {
			return a
		}
		_, indexed := fields["0"]
		if !indexed || fields["amr"] != nil || fields["auth_time"] != nil {
			a.Methods = decodeMethodList(fields["amr"])
			var at *int64
			if json.Unmarshal(fields["auth_time"], &at) == nil && at != nil && *at >= 0 {
				a.AuthTime = at
			}
			return a
		}
	}
	if len(stored) <= maxMethodsJSON {
		a.Methods = decodeMethodList(json.RawMessage(raw))
	}
	return a
}

// Go's own schema keeps time and methods in separate columns. A replacement
// repository can supply an opaque record instead. Never infer a missing
// timestamp in that record from the row's creation or expiration.
func sessionAuthentication(record *string, methods string, at int64) SessionAuthentication {
	if record != nil {
		return DecodeSessionAuthentication(*record)
	}
	a := SessionAuthentication{Methods: storedMethods(methods)}
	if at >= 0 {
		a.AuthTime = &at
	}
	return a
}
