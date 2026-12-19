//go:build conformance

package lukk

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"go.laravel.com/routing"
)

// TestPHPContract detects additions, removals and renames in the sibling
// package. Behavioral compatibility is tested separately by the HTTP suites.
func TestPHPContract(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	files := func(pattern string) []string {
		t.Helper()
		matches, err := filepath.Glob("../lukk/src/" + pattern)
		if err != nil || len(matches) == 0 {
			t.Fatalf("expected sibling sources for %s: %v", pattern, err)
		}
		return matches
	}
	compare := func(kind string, php, goNames map[string]bool) {
		t.Helper()
		if len(php) == 0 {
			t.Fatalf("no PHP %s found", kind)
		}
		for name := range php {
			if !goNames[name] {
				t.Errorf("missing Go %s %s", kind, name)
			}
		}
		for name := range goNames {
			if !php[name] {
				t.Errorf("unexpected Go %s %s", kind, name)
			}
		}
		t.Logf("PHP %s %d, Go %d", kind, len(php), len(goNames))
	}
	server, err := configure(Config{Issuer: "https://example.test", Audience: "lukk", SigningKey: []byte(secret()), EncryptionKey: []byte(secret()[:32]), PasswordCost: 4,
		Registration: true, TwoFactor: true, PasswordReset: true, EmailVerification: true, Abilities: true, RPID: "localhost", Origins: []string{"https://localhost"},
		AuthURL: "https://example.test/auth", ResetURL: "https://example.test/reset", URLKey: secret(), Notify: func(context.Context, string, string, string) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	router := routing.New()
	server.Routes(router.Prefix("/auth"))
	php, goNames := map[string]bool{}, map[string]bool{}
	for _, match := range regexp.MustCompile(`Route::(get|post|delete|put|patch)\('([^']+)'`).FindAllStringSubmatch(read("../lukk/src/routes/api.php"), -1) {
		php[strings.ToUpper(match[1])+" /auth/"+match[2]] = true
	}
	for _, route := range router.Routes() {
		for _, method := range route.Methods {
			if method != "HEAD" {
				goNames[method+" "+route.URI] = true
			}
		}
	}
	compare("routes", php, goNames)

	// Match concrete scenario URLs against the PHP parameterized routes.
	// An endpoint's presence alone says nothing about its HTTP behavior.
	mux := http.NewServeMux()
	mux.Handle("GET /auth/user", http.NotFoundHandler())
	for pattern := range php {
		mux.Handle(pattern, http.NotFoundHandler())
	}
	var scenarios map[string][]struct{ Method, Path string }
	if err := json.Unmarshal([]byte(read("testdata/scenarios.json")), &scenarios); err != nil {
		t.Fatal(err)
	}
	exercised := map[string]bool{}
	for name, steps := range scenarios {
		for _, step := range steps {
			method := step.Method
			if method == "" {
				method = http.MethodPost
			}
			_, pattern := mux.Handler(httptest.NewRequest(method, "/auth/"+step.Path, nil))
			if pattern == "" {
				t.Fatalf("unknown PHP route in %s: %s %s", name, method, step.Path)
			}
			exercised[pattern] = true
		}
	}
	// The host mounts the optional resource in both test apps. It must
	// be exercised separately from the package's own routes.
	if !exercised["GET /auth/user"] {
		t.Fatal("missing user resource coverage")
	}
	delete(exercised, "GET /auth/user")
	compare("routes exercised by shared scenarios", php, exercised)
	// Keep an explicit action inventory so removals and renames also
	// fail. Public actions take context first and report an error last.
	// Two PHP checks are internal to the equivalent Go transactions.
	actions := map[string]any{
		"AttemptLogin":                          (*Server).Attempt,
		"ChallengeTwoFactor":                    (*Server).ChallengeTwoFactor,
		"ChangePassword":                        (*Server).ChangePassword,
		"ClaimSession":                          (*Server).ClaimSession,
		"ConfirmPassword":                       (*Server).ConfirmPassword,
		"ConfirmPasswordUnchanged":              loginMatches,
		"ConfirmTwoFactor":                      (*Server).ConfirmTwoFactor,
		"DeleteAccount":                         (*Server).DeleteAccount,
		"DisableTwoFactor":                      (*Server).DisableTwoFactor,
		"EnableTwoFactor":                       (*Server).EnableTwoFactor,
		"EndSession":                            (*Server).EndSession,
		"EnsurePasswordStepUpMeetsAccountLevel": (*request).ensurePasswordLevel,
		"ExportAccount":                         (*Server).ExportAccount,
		"FinishPasskeyLogin":                    (*Server).FinishPasskeyLogin,
		"FinishPasskeyRegistration":             (*Server).FinishPasskeyRegistration,
		"RegenerateRecoveryCodes":               (*Server).RegenerateRecoveryCodes,
		"Register":                              (*Server).Register,
		"ResetPassword":                         (*Server).ResetPassword,
		"RevokeAllSessions":                     (*Server).RevokeAllSessions,
		"RevokeOtherSessions":                   (*Server).RevokeOtherSessions,
		"RevokeSession":                         (*Server).RevokeSession,
		"RotateRefreshToken":                    (*Server).RotateRefreshToken,
		"SendEmailVerification":                 (*Server).SendEmailVerification,
		"SendPasswordResetLink":                 (*Server).SendResetLink,
		"StartPasskeyConfirmation":              (*Server).StartPasskeyConfirmation,
		"StartPasskeyLogin":                     (*Server).StartPasskeyLogin,
		"StartPasskeyRegistration":              (*Server).StartPasskeyRegistration,
		"StartSession":                          (*Server).StartSessionForSubject,
		"VerifyEmail":                           (*Server).VerifyEmail,
		"VerifyTwoFactorChallenge":              (*Server).VerifyTwoFactorChallenge,
	}
	php, goNames = map[string]bool{}, map[string]bool{}
	for _, path := range files("Actions/*.php") {
		php[strings.TrimSuffix(filepath.Base(path), ".php")] = true
	}
	for name, action := range actions {
		goNames[name] = true
		if name == "ConfirmPasswordUnchanged" || name == "EnsurePasswordStepUpMeetsAccountLevel" {
			continue
		}
		typ := reflect.TypeOf(action)
		if typ.NumIn() < 2 || typ.In(0) != reflect.TypeFor[*Server]() || typ.In(1) != reflect.TypeFor[context.Context]() || typ.NumOut() == 0 || typ.Out(typ.NumOut()-1) != reflect.TypeFor[error]() {
			t.Errorf("%s must be a Server action with context first and error last", name)
		}
	}
	compare("actions", php, goNames)

	php, goNames = map[string]bool{}, map[string]bool{}
	for _, path := range files("Events/*.php") {
		php[strings.TrimSuffix(filepath.Base(path), ".php")] = true
	}
	for _, match := range regexp.MustCompile(`EventKind\s*=\s*"([^"]+)"`).FindAllStringSubmatch(read("events.go"), -1) {
		goNames[match[1]] = true
	}
	compare("events", php, goNames)
	php, goNames = map[string]bool{}, map[string]bool{}
	for _, path := range files("Console/*Command.php") {
		match := regexp.MustCompile(`\$signature\s*=\s*'([^ '\n]+)`).FindStringSubmatch(read(path))
		if match == nil {
			t.Fatalf("could not read command name in %s", path)
		}
		php[match[1]] = true
	}
	for _, command := range []interface{ Name() string }{&keyCommand{}, &secretCommand{}, &releaseCommand{}, &pruneCommand{}} {
		goNames[command.Name()] = true
	}
	compare("commands", php, goNames)
	php, goNames = map[string]bool{}, map[string]bool{}
	for _, path := range files("Contracts/*Response.php") {
		php[strings.TrimSuffix(filepath.Base(path), ".php")] = true
	}
	responses := reflect.TypeFor[Responses]()
	for i := range responses.NumField() {
		goNames[responses.Field(i).Name+"Response"] = true
	}
	compare("responses", php, goNames)
}

// Keep the review inventory tied to actual suites in both checkouts.
// A related test does not imply assertion-by-assertion equivalence.
func TestPHPTestInventory(t *testing.T) {
	data, err := os.ReadFile("PHP_TESTS.md")
	if err != nil {
		t.Fatal(err)
	}
	const root = "../lukk/tests"
	files := map[string]bool{}
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(path, "Test.php") {
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			files[filepath.ToSlash(rel)] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	row := regexp.MustCompile("(?m)^\\| `([^`]+Test.php)` \\| [0-9]+ \\| (?:PHP-specific|\\[(Test\\w+)\\]\\(([\\w/]+_test\\.go)\\)) \\|$")
	for _, m := range row.FindAllStringSubmatch(string(data), -1) {
		if !files[m[1]] {
			t.Errorf("unknown or duplicate PHP test file %s", m[1])
		}
		delete(files, m[1])
		if m[2] == "" {
			continue
		}
		src, err := os.ReadFile(m[3])
		if err != nil || !strings.Contains(string(src), "func "+m[2]+"(") {
			t.Errorf("%s: check %s in %s", m[1], m[2], m[3])
		}
	}
	for path := range files {
		t.Errorf("review %s and add it to PHP_TESTS.md", path)
	}
}
