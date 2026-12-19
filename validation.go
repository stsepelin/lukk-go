package lukk

import (
	"context"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"go.laravel.com/hash"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"golang.org/x/text/unicode/norm"
)

type fieldErrors map[string]string

// ValidationError retains Laravel's field order and all failing rules. Fields
// remains the first message per field for callers of the original action API.
func ValidationError(fields validation.Errors) *AuthError {
	if len(fields) == 0 {
		return nil
	}
	err := &AuthError{Status: 422, Fields: fieldErrors{}, Validation: fields}
	count := 0
	for name, messages := range fields.All() {
		if len(messages) == 0 {
			continue
		}
		if count == 0 {
			err.Message = messages[0]
		}
		err.Fields[name] = messages[0]
		count += len(messages)
	}
	switch count {
	case 0:
		return nil
	case 1:
	case 2:
		err.Message += " (and 1 more error)"
	default:
		err.Message += fmt.Sprintf(" (and %d more errors)", count-1)
	}
	return err
}

func validationError(fields fieldErrors) *AuthError {
	var ordered validation.Errors
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		ordered.Add(name, fields[name])
	}
	return ValidationError(ordered)
}

func fieldMessage(name, reason string) string {
	return "The " + strings.ReplaceAll(name, "_", " ") + " field " + reason + "."
}

func emptyInput(v any) bool {
	switch value := v.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(value) == ""
	case object:
		return len(value) == 0
	case []any:
		return len(value) == 0
	}
	return false
}

// A failed required rule stops subsequent rules on that field.
func required(fields *validation.Errors, name string, value any) bool {
	if emptyInput(value) {
		fields.Add(name, fieldMessage(name, "is required"))
		return false
	}
	return true
}

func stringInput(fields *validation.Errors, name string, value any, limit int) (string, bool) {
	v, ok := value.(string)
	if !ok {
		fields.Add(name, fieldMessage(name, "must be a string"))
	} else if limit > 0 && utf8.RuneCountInString(v) > limit {
		fields.Add(name, fieldMessage(name, fmt.Sprintf("must not be greater than %d characters", limit)))
	}
	return v, ok
}

func requiredString(fields *validation.Errors, name string, value any) {
	if required(fields, name, value) {
		stringInput(fields, name, value, 255)
	}
}

func regexInput(v any) bool {
	switch v.(type) {
	case string, float64, int, int64:
		return true
	}
	return false
}

func (q *request) validateLogin() validation.Errors {
	var fields validation.Errors
	for _, name := range []string{q.cfg.Identifier, "password"} {
		value, present := q.body[name]
		if !present {
			continue
		}
		if v, ok := value.(string); ok {
			if name != "password" {
				v = strings.TrimSpace(v)
			}
			if v == "" {
				value = nil
			} else if strings.TrimSpace(v) == "" {
				continue
			}
		}
		v, _ := stringInput(&fields, name, value, 255)
		badFormat := !regexInput(value)
		if name == "password" {
			badFormat = badFormat || strings.ContainsRune(v, 0)
		} else {
			badFormat = badFormat || !identifierCharacters(v)
		}
		if badFormat {
			fields.Add(name, fieldMessage(name, "format is invalid"))
		}
	}
	return fields
}

func (q *request) validateEmail(fields *validation.Errors) {
	q.emailRules(fields, false)
}

// Registration bounds the address before checking its syntax. Both
// password broker requests run those two rules in the opposite order.
func (q *request) emailRules(fields *validation.Errors, registration bool) {
	if !required(fields, "email", q.body["email"]) {
		return
	}
	raw, ok := stringInput(fields, "email", q.body["email"], 0)
	email := q.email()
	bounded := func() {
		if utf8.RuneCountInString(raw) > 255 {
			fields.Add("email", fieldMessage("email", "must not be greater than 255 characters"))
		}
	}
	if registration {
		bounded()
	}
	// The PHP email rule permits NUL in the local part. The identifier
	// rule below always rejects it before any lookup can take place.
	local, domain, hasDomain := strings.Cut(email, "@")
	syntax := email
	if hasDomain && strings.ContainsRune(local, 0) {
		syntax = strings.ReplaceAll(local, "\x00", "") + "@" + domain
	}
	if !ok || !emailSyntax(syntax) {
		fields.Add("email", fieldMessage("email", "must be a valid email address"))
	}
	if !registration {
		bounded()
	}
	if !regexInput(q.body["email"]) || !identifierCharacters(email) {
		fields.Add("email", fieldMessage("email", "format is invalid"))
	}
}

func (q *request) passwordErrors(ctx context.Context, op string) (validation.Errors, error) {
	var fields validation.Errors
	switch op {
	case "confirm":
		requiredString(&fields, "password", q.body["password"])
		return fields, nil
	case "password":
		requiredString(&fields, "current_password", q.body["current_password"])
	case "reset":
		requiredString(&fields, "token", q.body["token"])
		q.validateEmail(&fields)
	case "register":
		if q.cfg.Hooks.RegisterUsing == nil || q.body["name"] != nil {
			if v := q.body["name"]; required(&fields, "name", v) {
				name, _ := stringInput(&fields, "name", v, 255)
				if !regexInput(v) || !utf8.ValidString(name) || strings.ContainsRune(name, 0) {
					fields.Add("name", fieldMessage("name", "format is invalid"))
				}
			}
		}
		if field := q.cfg.Identifier; field != "email" {
			if v := q.body[field]; required(&fields, field, v) {
				stringInput(&fields, field, v, 255)
				if !regexInput(v) || !identifierCharacters(q.identifier()) {
					fields.Add(field, fieldMessage(field, "format is invalid"))
				}
			}
		}
		if q.cfg.Identifier == "email" || q.cfg.EmailVerification || q.cfg.PasswordReset || q.email() != "" {
			q.emailRules(&fields, true)
		}
	}
	if !required(&fields, "password", q.body["password"]) {
		return fields, nil
	}
	p, ok := q.body["password"].(string)
	if !ok && op != "register" {
		fields.Add("password", fieldMessage("password", "must be a string"))
	}
	if !reflect.DeepEqual(q.body["password"], q.body["password_confirmation"]) {
		fields.Add("password", fieldMessage("password", "confirmation does not match"))
	}
	if !ok {
		if op == "register" && len(fields.Messages("password")) == 0 {
			fields.Add("password", fieldMessage("password", "must be a string"))
		}
		return fields, nil
	}
	if op == "password" && q.field("current_password") == p {
		fields.Add("password", fieldMessage("password", "and current password must be different"))
	}
	if utf8.RuneCountInString(p) > 255 {
		fields.Add("password", fieldMessage("password", "must not be greater than 255 characters"))
	}
	if op != "register" && strings.ContainsRune(p, 0) {
		fields.Add("password", fieldMessage("password", "format is invalid"))
	}
	normalized := norm.NFKC.String(p)
	if q.cfg.PasswordDriver != "argon2id" && len(normalized) > hash.MaxBytes {
		fields.Add("password", "The password may not be longer than 72 bytes.")
	}
	// Resolve rule.Password against the application's context. Ask it
	// once, about the exact spelling that will be hashed.
	policy := q.cfg.PasswordPolicy
	if policy == nil {
		policy = rule.Password
	}
	form := struct {
		Password string `json:"password"`
	}{Password: normalized}
	failures, err := validation.Validate(ctx, &form, rule.Field(&form.Password, policy))
	if err != nil {
		return nil, err
	}
	for _, message := range failures.Messages("password") {
		fields.Add("password", message)
	}
	// Registration checks type and NUL in Laravel's after-validation
	// hook only when the password has no prior failures.
	if op == "register" && len(fields.Messages("password")) == 0 && strings.ContainsRune(p, 0) {
		fields.Add("password", fieldMessage("password", "format is invalid"))
	}
	return fields, nil
}

func (q *request) validateChallenge(requireToken bool) validation.Errors {
	var fields validation.Errors
	if requireToken && required(&fields, "challenge_token", q.body["challenge_token"]) {
		stringInput(&fields, "challenge_token", q.body["challenge_token"], 0)
	}
	for _, name := range []string{"code", "recovery_code"} {
		if v := q.body[name]; v != nil {
			stringInput(&fields, name, v, 0)
		}
		if !emptyInput(q.body["code"]) && !emptyInput(q.body["recovery_code"]) {
			other := "code"
			if name == "code" {
				other = "recovery code"
			}
			fields.Add(name, fieldMessage(name, "prohibits "+other+" from being present"))
		}
	}
	return fields
}

var ceremonyID = regexp.MustCompile("^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$")

func (q *request) validateCredential(registration bool) validation.Errors {
	var fields validation.Errors
	if !registration && required(&fields, "ceremony_id", q.body["ceremony_id"]) {
		id, _ := stringInput(&fields, "ceremony_id", q.body["ceremony_id"], 0)
		if !ceremonyID.MatchString(id) {
			fields.Add("ceremony_id", fieldMessage("ceremony_id", "must be a valid UUID"))
		}
	}
	credential, ok := q.body["credential"].(object)
	if required(&fields, "credential", q.body["credential"]) && !ok {
		if _, list := q.body["credential"].([]any); !list {
			fields.Add("credential", fieldMessage("credential", "must be an array"))
		}
	}
	if registration {
		if v := q.body["name"]; v != nil {
			name, _ := stringInput(&fields, "name", v, 255)
			if !regexInput(v) || !utf8.ValidString(name) || strings.ContainsRune(name, 0) {
				fields.Add("name", fieldMessage("name", "format is invalid"))
			}
		}
	} else if required(&fields, "credential.id", credential["id"]) {
		id, _ := stringInput(&fields, "credential.id", credential["id"], 0)
		if !regexInput(credential["id"]) || !utf8.ValidString(id) {
			fields.Add("credential.id", fieldMessage("credential.id", "format is invalid"))
		}
	}
	return fields
}
