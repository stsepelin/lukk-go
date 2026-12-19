//go:build integration

package lukk

import (
	"io/fs"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Like PHP's suite layout check, catch a new test directory or a misspelled
// build tag that silently leaves tests out of every supported test run.
func TestSuiteLayout(t *testing.T) {
	discovered := map[string]bool{}
	const format = `{{range .TestGoFiles}}{{$.Dir}}/{{.}}{{"\n"}}{{end}}{{range .XTestGoFiles}}{{$.Dir}}/{{.}}{{"\n"}}{{end}}`
	for _, tags := range []string{"", "integration", "integration,conformance", "mutation"} {
		out, err := exec.CommandContext(t.Context(), "go", "list", "-tags="+tags, "-f", format, "./...").CombinedOutput()
		if err != nil {
			t.Fatalf("go list: %v: %s", err, out)
		}
		for _, file := range strings.Split(string(out), "\n") {
			if file != "" {
				discovered[filepath.Clean(file)] = true
			}
		}
	}
	root, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "vendor" || d.Name() == "testdata") {
			return filepath.SkipDir
		}
		if strings.HasSuffix(d.Name(), "_test.go") && !discovered[path] {
			t.Errorf("%s is absent from the unit, integration and conformance suites", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
