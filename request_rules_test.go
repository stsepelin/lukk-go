package lukk

import (
	"maps"
	"strings"
	"testing"

	"go.laravel.com/validation"
)

// Mirror the isolated rules from PHP's FormRequestRulesTest and
// RegisterRequestTest. Assert the rule on its field, since an unrelated
// failure on the same request can otherwise hide a missing check.
func TestRequestRules(t *testing.T) {
	t.Parallel()
	q := request{Server: &Server{cfg: Config{Identifier: "email"}}}
	large := strings.Repeat("x", 256)
	array := []any{"x"}
	check := func(fields validation.Errors, field, want string) {
		t.Helper()
		messages := fields.Messages(field)
		if want == "" && len(messages) != 0 || !strings.Contains(strings.Join(messages, " "), want) {
			t.Errorf("%s: expected %q, got %v", field, want, messages)
		}
	}
	signup := object{"email": "ada@example.test", "password": "password", "password_confirmation": "password", "name": "Ada"}
	for _, op := range []string{"password", "register"} {
		t.Run(op, func(t *testing.T) {
			for _, tc := range []struct {
				value  any
				reason string
			}{{nil, "required"}, {large, "255"}, {"short", "at least 8"}, {"new-pass\x00word", "format"}} {
				q.body = maps.Clone(signup)
				q.body["password"], q.body["password_confirmation"] = tc.value, tc.value
				check(mustPasswordErrors(t, &q, op), "password", tc.reason)
			}
			q.body = maps.Clone(signup)
			q.body["password_confirmation"] = "different"
			check(mustPasswordErrors(t, &q, op), "password", "confirmation")
		})
	}
	for _, tc := range []struct {
		value  any
		reason string
	}{{nil, "required"}, {array, "string"}, {large, "255"}} {
		for op, field := range map[string]string{"password": "current_password", "confirm": "password", "register": "name"} {
			q.body = maps.Clone(signup)
			q.body[field] = tc.value
			check(mustPasswordErrors(t, &q, op), field, tc.reason)
		}
		q.cfg.Identifier = "username"
		q.body = maps.Clone(signup)
		q.body["username"] = tc.value
		check(mustPasswordErrors(t, &q, "register"), "username", tc.reason)
		q.cfg.Identifier = "email"
	}
	q.body = maps.Clone(signup)
	q.body["current_password"] = signup["password"]
	check(mustPasswordErrors(t, &q, "password"), "password", "different")
	q.body["name"] = "New\x00Admin"
	check(mustPasswordErrors(t, &q, "register"), "name", "format")
	q.body = maps.Clone(signup)
	q.body["username"] = "new\x00user"
	q.cfg.Identifier = "username"
	check(mustPasswordErrors(t, &q, "register"), "username", "format")
	q.cfg.Identifier = "email"
	for _, tc := range []struct {
		value  any
		reason string
	}{{nil, "required"}, {array, "string"}, {"bad", "valid email"}, {strings.Repeat("a", 250) + "@x.com", "255"}, {"ada@example.test\x00x", "format"}, {"a\u200b@example.test", "format"}} {
		q.body = maps.Clone(signup)
		q.body["email"] = tc.value
		var fields validation.Errors
		q.validateEmail(&fields)
		check(fields, "email", tc.reason)
		check(mustPasswordErrors(t, &q, "register"), "email", tc.reason)
	}
	for _, name := range []string{"code", "recovery_code", "challenge_token"} {
		q.body = object{"challenge_token": "ct", name: array}
		check(q.validateChallenge(true), name, "string")
	}
	q.body = object{}
	check(q.validateChallenge(true), "challenge_token", "required")
	for _, field := range []string{"code", "recovery_code"} {
		q.body = object{"challenge_token": "ct", "code": "123456", "recovery_code": "r"}
		check(q.validateChallenge(true), field, "prohibits")
		q.body = object{"challenge_token": "ct", "code": nil, "recovery_code": nil}
		check(q.validateChallenge(true), field, "")
	}
	for _, registration := range []bool{false, true} {
		q.body = object{}
		check(q.validateCredential(registration), "credential", "required")
		q.body = object{"credential": "x"}
		check(q.validateCredential(registration), "credential", "array")
	}
	q.body = object{"credential": object{"id": "x"}}
	check(q.validateCredential(false), "ceremony_id", "required")
	q.body["ceremony_id"] = array
	check(q.validateCredential(false), "ceremony_id", "string")
	check(q.validateCredential(true), "name", "")
	q.body["name"] = array
	check(q.validateCredential(true), "name", "string")
	q.body["name"] = large
	check(q.validateCredential(true), "name", "255")
	q.body["credential"] = object{"type": "public-key"}
	check(q.validateCredential(false), "credential.id", "required")
	q.body["credential"] = object{"id": array}
	check(q.validateCredential(false), "credential.id", "string")
	for _, field := range []string{"email", "password"} {
		q.body = object{}
		check(q.validateLogin(), field, "")
		q.body[field] = array
		check(q.validateLogin(), field, "string")
		q.body[field] = large
		check(q.validateLogin(), field, "255")
		q.body[field] = "a\x00b"
		check(q.validateLogin(), field, "format")
	}
	for _, invisible := range []string{"\x01", "\u0085", "\u200b", "\u00ad", "\u034f", "\u20dd", "\u3000", "\u00a0", "\t"} {
		q.body = object{"email": "victim" + invisible + "@example.com"}
		check(q.validateLogin(), "email", "format")
	}
	for _, id := range []string{"ada@example.test", "jérôme.müller@exämple.test", "हिन्दी@उदाहरण.भारत", "ผู้ใช้@ตัวอย่าง.ไทย", "用户@例子.广告", "Ada Lovelace", "o'brien@example.ie", "می\u200cخواهم", "dev👩\u200d💻", "room1\ufe0f\u20e3"} {
		q.body = object{"email": id}
		check(q.validateLogin(), "email", "")
	}
}

func mustPasswordErrors(t *testing.T, q *request, op string) validation.Errors {
	t.Helper()
	fields, err := q.passwordErrors(t.Context(), op)
	if err != nil {
		t.Fatal(err)
	}
	return fields
}
