//go:build mutation

// Run from the module root with go run -tags mutation ./scripts.
// Test executables and the source overlay live only in a private temp dir.
package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	jobs   = flag.Int("jobs", min(6, runtime.GOMAXPROCS(0)), "maximum parallel test processes")
	filter = flag.String("match", ".", "regular expression for file:line:column and operator")
	report = flag.String("report", "", "write a JSON report to this file")
)

func main() {
	flag.Parse()
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

type binary struct{ path, dir string }
type test struct {
	binary
	name     string
	duration time.Duration
	sites    int
}
type result struct {
	mutant
	Status  string
	Test    string `json:",omitempty"`
	Retried bool   `json:",omitempty"`
}

func build(dir string, pkg pkg, overlay string, index int) ([]test, error) {
	bin := binary{filepath.Join(dir, fmt.Sprintf("suite-%d.test", index)), pkg.Dir}
	cmd := exec.Command("go", "test", "-c", "-tags=integration", "-overlay="+overlay, "-o", bin.path, pkg.ImportPath)
	if output, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("compile %s: %w\n%s", pkg.Name, err, output)
	}
	list := exec.Command(bin.path, "-test.list=^Test")
	list.Dir = bin.dir
	b, err := list.Output()
	if err != nil {
		return nil, err
	}
	var tests []test
	for name := range strings.Lines(string(b)) {
		if strings.HasPrefix(name, "Test") {
			tests = append(tests, test{binary: bin, name: strings.TrimSpace(name)})
		}
	}
	return tests, nil
}

func parallel[T any](items []T, work func(T)) {
	q := make(chan T)
	var wg sync.WaitGroup
	for range *jobs {
		wg.Go(func() {
			for item := range q {
				work(item)
			}
		})
	}
	for _, item := range items {
		q <- item
	}
	close(q)
	wg.Wait()
}

func execute(bin binary, names []string, id int) ([]int, string, error) {
	timeout := 30 * time.Second
	if id == 0 {
		timeout = 90 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout+5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin.path, "-test.run=^("+strings.Join(names, "|")+")$", "-test.failfast", "-test.timeout="+timeout.String(), "-test.parallel=4")
	cmd.Dir = bin.dir
	// A mutant must never touch a developer's configured database servers.
	cmd.Env = append(os.Environ(), "GOMAXPROCS=3", "LUKK_MUTATION_ID="+strconv.Itoa(id), "LUKK_TEST_POSTGRES=", "LUKK_TEST_MYSQL=", "LUKK_TEST_MARIADB=")
	data, startErr := cmd.CombinedOutput()
	if cmd.ProcessState == nil {
		return nil, "", startErr
	}
	if ctx.Err() != nil {
		return nil, "", ctx.Err()
	}
	hits, failed, err := classify(data, cmd.ProcessState.ExitCode(), id)
	if err != nil {
		return nil, "", fmt.Errorf("%s (%s): %w", bin.path, strings.Join(names, ","), err)
	}
	return hits, failed, nil
}

func classify(data []byte, exitCode int, id int) ([]int, string, error) {
	var hits []int
	var log bytes.Buffer
	failed := ""
	for line := range strings.Lines(string(data)) {
		if value, ok := strings.CutPrefix(line, "LUKK_MUTATION_REACHED "); ok {
			n, e := strconv.Atoi(strings.TrimSpace(value))
			if e != nil {
				return nil, "", e
			}
			hits = append(hits, n)
			continue
		}
		if name, ok := strings.CutPrefix(strings.TrimSpace(line), "--- FAIL: "); ok && failed == "" {
			failed, _, _ = strings.Cut(name, " ")
		}
		log.WriteString(line)
	}
	output := log.String()
	if strings.Contains(output, "panic: test timed out") {
		return nil, "", context.DeadlineExceeded
	}
	if exitCode == 0 && strings.HasSuffix(output, "PASS\n") && !strings.Contains(output, "no tests to run") {
		return hits, "", nil
	}
	if id != 0 && slices.Contains(hits, id) && failed != "" && (exitCode == 1 || exitCode == 2) {
		return hits, failed, nil
	}
	return nil, "", fmt.Errorf("unexpected test exit %d: %.600s", exitCode, output)
}

func measure(tests []test) (map[int][]test, error) {
	var mu sync.Mutex
	index := map[int][]test{}
	var failures []error
	parallel(tests, func(t test) {
		start := time.Now()
		hits, _, err := execute(t.binary, []string{t.name}, 0)
		t.duration = time.Since(start)
		t.sites = len(hits)
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			failures = append(failures, err)
			return
		}
		for _, id := range hits {
			index[id] = append(index[id], t)
		}
	})
	return index, errors.Join(failures...)
}

func check(m mutant, tests []test, runTests func(binary, []string, int) ([]int, string, error)) (result, error) {
	r := result{mutant: m, Status: "uncovered"}
	// A quick first failure avoids paying for slow end-to-end flows at
	// heavily used sites. Run the rest in batches before scoring a survivor.
	slices.SortFunc(tests, func(a, b test) int {
		return cmp.Or(cmp.Compare(a.sites, b.sites), cmp.Compare(a.duration, b.duration), cmp.Compare(a.name, b.name))
	})
	var interruption error
	for batch := 0; len(tests) > 0; batch++ {
		b := tests[0].binary
		var names []string
		rest := tests[:0]
		limit := 1
		if batch >= 3 && interruption == nil {
			limit = 16
		}
		for _, t := range tests {
			if t.binary == b && len(names) < limit {
				names = append(names, t.name)
			} else {
				rest = append(rest, t)
			}
		}
		hits, failed, err := runTests(b, names, m.ID)
		if err != nil {
			// A hung test can mask another test's assertion in the same process.
			// Isolate those tests. Only an independent failure can score a kill.
			if interruption == nil {
				interruption = err
			}
			if len(names) > 1 {
				retry := make([]test, 0, len(tests))
				for _, name := range names {
					retry = append(retry, test{binary: b, name: name})
				}
				rest = append(retry, rest...)
			}
			tests = rest
			r.Retried = len(tests) > 0 || r.Retried
			continue
		}
		if failed != "" {
			r.Status = "killed"
			r.Test = failed
			return r, nil
		}
		if slices.Contains(hits, m.ID) {
			r.Status = "survived"
		}
		tests = rest
	}
	return r, interruption
}

func run() error {
	if *jobs < 1 {
		return fmt.Errorf("-jobs must be positive")
	}
	pattern, err := regexp.Compile(*filter)
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "lukk-mutation-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	in := instrumenter{set: token.NewFileSet()}
	pkgs, imp, err := packages(in.set)
	if err != nil {
		return err
	}
	overlay, err := in.overlay(tmp, pkgs, imp)
	if err != nil {
		return err
	}
	var mutants []mutant
	for _, m := range in.sites {
		if pattern.MatchString(m.String()) {
			mutants = append(mutants, m)
		}
	}
	if len(mutants) == 0 {
		return fmt.Errorf("no mutations selected")
	}
	fmt.Printf("Selected %d of %d mutations in %d packages\n", len(mutants), len(in.sites), len(pkgs))
	var tests []test
	for i, p := range pkgs {
		if len(p.TestGoFiles)+len(p.XTestGoFiles) == 0 {
			continue
		}
		suite, err := build(tmp, p, overlay, i)
		if err != nil {
			return err
		}
		tests = append(tests, suite...)
	}
	if len(tests) == 0 {
		return errors.New("no baseline tests found")
	}
	fmt.Printf("Measuring %d baseline tests\n", len(tests))
	index, err := measure(tests)
	if err != nil {
		return err
	}
	fmt.Printf("Baseline reaches %d sites\n", len(index))
	results := make([]result, 0, len(mutants))
	counts := map[string]int{}
	var mu sync.Mutex
	parallel(mutants, func(m mutant) {
		r, err := check(m, index[m.ID], execute)
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			r.Status = "error"
			if errors.Is(err, context.DeadlineExceeded) {
				r.Status = "timeout"
			}
			fmt.Fprintln(os.Stderr, m, err)
		}
		counts[r.Status]++
		if r.Status != "killed" {
			fmt.Printf("%s %s\n", r.Status, m)
		}
		results = append(results, r)
		if len(results)%200 == 0 {
			fmt.Printf("Completed %d of %d\n", len(results), len(mutants))
		}
	})
	if *report != "" {
		slices.SortFunc(results, func(a, b result) int { return a.ID - b.ID })
		data, err := json.MarshalIndent(results, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(*report, data, 0600); err != nil {
			return err
		}
	}
	fmt.Printf("Survived %d, uncovered %d, timed out %d, errors %d\n", counts["survived"], counts["uncovered"], counts["timeout"], counts["error"])
	killed := counts["killed"]
	fmt.Printf("Detected %d of %d mutations (%.2f%%)\n", killed, len(results), 100*float64(killed)/float64(len(results)))
	if killed != len(results) {
		return fmt.Errorf("mutation score must be 100%%")
	}
	return nil
}
