//go:build integration

package lukk

import (
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Runtime-specific cases still run in Pest. Require an exact, reviewed
// identity for each one, even during --update. A related Go test does not
// count as an observed PHP result.
func checkRuntimeCases(t *testing.T, unmatched map[string]bool) (int, int) {
	t.Helper()
	data, err := os.ReadFile("testdata/php-runtime.tsv")
	if err != nil {
		t.Fatal(err)
	}
	tests := map[string]func(*testing.T){
		"TestDeclaredGuardNames":          TestDeclaredGuardNames,
		"TestDisabledActions":             TestDisabledActions,
		"TestGuardConfigurationConflicts": TestGuardConfigurationConflicts,
		"TestMissingPackageConfig":        TestMissingPackageConfig,
		"TestRefreshQueries":              TestRefreshQueries,
	}
	rows, ok := strings.CutPrefix(string(data), "pest_case\tgo_check\truntime_difference\n")
	if !ok {
		t.Fatal("invalid runtime case header")
	}
	accounted := map[string]string{}
	selected := map[string]bool{}
	phpOnly := 0
	for line := range strings.Lines(rows) {
		fields := strings.Split(strings.TrimSuffix(line, "\n"), "\t")
		if len(fields) != 3 || strings.TrimSpace(fields[2]) == "" {
			t.Fatal("runtime case needs an identity, check and explanation")
		}
		id, name := fields[0], fields[1]
		if !unmatched[id] || accounted[id] != "" {
			t.Fatalf("stale or duplicate runtime case %q", id)
		}
		accounted[id] = name
		if name == "php-only" {
			phpOnly++
		} else if tests[name] == nil {
			t.Fatalf("no native check %q for %q", name, id)
		} else {
			selected[name] = true
		}
	}
	for id := range unmatched {
		if accounted[id] == "" {
			t.Errorf("missing comparison or runtime explanation for %q", id)
		}
	}
	// The parent waits for parallel subtests before the report can be saved.
	t.Run("runtime", func(t *testing.T) {
		for _, name := range slices.Sorted(maps.Keys(selected)) {
			t.Run(name, func(t *testing.T) {
				t.Cleanup(func() {
					if t.Skipped() {
						t.Errorf("%s must run during case comparison", name)
					}
				})
				tests[name](t)
			})
		}
	})
	return len(accounted) - phpOnly, phpOnly
}

func pestFile(id string) string {
	class, _, _ := strings.Cut(id, "::")
	return strings.ReplaceAll(strings.TrimPrefix(class, "P\\Tests\\"), "\\", "/") + ".php"
}

// Standalone Go CI has no sibling PHP checkout. Verify the last live
// report against the same runtime checks and file inventory there too.
func TestRecordedCaseInventory(t *testing.T) {
	data, err := os.ReadFile("testdata/php-cases.tsv")
	if err != nil {
		t.Fatal(err)
	}
	rows, ok := strings.CutPrefix(string(data), "pest_case\tcompared_operations\n")
	if !ok || rows == "" {
		t.Fatal("empty or malformed case report")
	}
	unmatched := map[string]bool{}
	inventory := map[string]int{}
	previous := ""
	for line := range strings.Lines(rows) {
		id, ops, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "\t")
		if !ok || id <= previous || ops == "" || strings.Contains(ops, "\t") {
			t.Fatalf("malformed or out-of-order case %q", id)
		}
		previous = id
		inventory[pestFile(id)]++
		if ops == "-" {
			unmatched[id] = true
		}
	}
	checkPHPInventoryCounts(t, inventory)
	checkRuntimeCases(t, unmatched)
}

func checkPHPInventoryCounts(t *testing.T, inventory map[string]int) {
	t.Helper()
	md, err := os.ReadFile("PHP_TESTS.md")
	if err != nil {
		t.Fatal(err)
	}
	row := regexp.MustCompile("(?m)^\\| \x60([^\x60]+Test.php)\x60 \\| ([0-9]+) \\|")
	expected := map[string]int{}
	for _, match := range row.FindAllSubmatch(md, -1) {
		name := string(match[1])
		if expected[name] != 0 {
			t.Errorf("duplicate PHP inventory row for %s", name)
		}
		expected[name], _ = strconv.Atoi(string(match[2]))
	}
	if len(expected) != len(inventory) {
		t.Errorf("inventory lists %d files, report contains %d", len(expected), len(inventory))
	}
	for path, n := range inventory {
		if expected[path] != n {
			t.Errorf("stale inventory for %s (%d Pest cases)", path, n)
		}
	}
}
