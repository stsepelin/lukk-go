//go:build mutation

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProcessResults(t *testing.T) {
	const hit = "LUKK_MUTATION_REACHED 3\n"
	const fail = "--- FAIL: TestGuard (0.01s)\nFAIL\n"
	for _, tc := range []struct {
		name, output    string
		code, id        int
		killed, invalid bool
	}{
		{"baseline", hit + "PASS\n", 0, 0, false, false},
		{"survivor", hit + "PASS\n", 0, 3, false, false},
		{"failure", hit + fail, 1, 3, true, false},
		{"failing baseline", hit + fail, 1, 0, false, true},
		{"other site", hit + fail, 1, 2, false, true},
		{"interrupted", hit + fail, -1, 3, false, true},
		{"unexpected exit", hit + "panic: no test\n", 2, 3, false, true},
		{"no tests", "testing: warning: no tests to run\nPASS\n", 0, 3, false, true},
		{"malformed hit", "LUKK_MUTATION_REACHED bad\nPASS\n", 0, 3, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, test, err := classify([]byte(tc.output), tc.code, tc.id)
			if (test == "TestGuard") != tc.killed || (err != nil) != tc.invalid {
				t.Fatal(test, err)
			}
		})
	}
	if _, _, err := classify([]byte(hit+fail+"panic: test timed out after 30s\n"), 2, 3); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

// The only tests live in a different package from the mutated functions.
// This also exercises overlay imports, nested operators and short circuiting.
func TestModuleRun(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	t.Setenv("GOWORK", "off")
	if err := os.Mkdir("guard", 0700); err != nil {
		t.Fatal(err)
	}
	source := map[string]string{
		"go.mod": "module example.org/fixture\n\ngo 1.27.0\n",
		"guard/check.go": `package guard
const Max = 1 + 1
func Accept(n *int) bool { return n != nil && !(*n + 1 > Max) }
func Prefix(s string) string { return "prefix" + s }
func Always(n int) bool { return n < Max }
func Unused(n int) bool { return n == Max }
`,
		"check.go": "package fixture\n",
		"check_test.go": `//go:build integration

package fixture
import ("testing";"example.org/fixture/guard")
func TestAccept(t *testing.T) {
 if guard.Accept(nil) || !guard.Accept(new(1)) || guard.Accept(new(2)) || !guard.Always(0) {t.Fatal("wrong boundary")}
}
`,
	}
	for path, data := range source {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	oldFilter, oldReport := *filter, *report
	t.Cleanup(func() { *filter, *report = oldFilter, oldReport })
	*report = filepath.Join(root, "report.json")
	*filter = "^missing"
	if err := run(); err == nil || !strings.Contains(err.Error(), "no mutations selected") {
		t.Fatal(err)
	}
	*filter = "."
	if err := run(); err == nil || !strings.Contains(err.Error(), "score must be 100%") {
		t.Fatal(err)
	}
	data, err := os.ReadFile(*report)
	if err != nil {
		t.Fatal(err)
	}
	var results []result
	if err := json.Unmarshal(data, &results); err != nil {
		t.Fatal(err)
	}
	if len(results) != 7 {
		t.Fatalf("unexpected mutations: %+v", results)
	}
	for i, r := range results {
		want := map[int]string{3: "killed", 5: "survived", 6: "uncovered"}[r.Line]
		if r.ID != i+1 || r.File != "guard/check.go" || want == "" || r.Status != want || (want == "killed") != (r.Test == "TestAccept") {
			t.Fatalf("unexpected result %+v", r)
		}
	}
	for path, want := range source {
		if got, err := os.ReadFile(path); err != nil || string(got) != want {
			t.Fatal("changed source", path, err)
		}
	}
}

func TestInterruptedBatchRequiresIndependentFailure(t *testing.T) {
	for _, detect := range []bool{false, true} {
		tests := []test{{name: "TestA"}, {name: "TestAA"}, {name: "TestAB"}, {name: "TestB"}, {name: "TestC"}}
		result, err := check(mutant{ID: 1}, tests, func(_ binary, names []string, id int) ([]int, string, error) {
			if len(names) > 1 || names[0] == "TestB" {
				return nil, "", context.DeadlineExceeded
			}
			if names[0] == "TestC" && detect {
				return []int{id}, names[0], nil
			}
			return []int{id}, "", nil
		})
		if !result.Retried {
			t.Fatal("did not isolate interrupted batch")
		}
		if detect {
			if err != nil || result.Status != "killed" || result.Test != "TestC" {
				t.Fatal(result, err)
			}
		} else if !errors.Is(err, context.DeadlineExceeded) || result.Status == "killed" {
			t.Fatal("scored timeout", result, err)
		}
	}
}
