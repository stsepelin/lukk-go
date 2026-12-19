//go:build ignore

// Run with go run scripts/mutation.go. Only mutates a temporary copy.
// Test build errors and unexpected exits fail the run without scoring a kill.
package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	dir, err := os.MkdirTemp("", "lukk-policy-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	source, err := os.ReadFile("policy.go")
	if err != nil {
		return err
	}
	for _, name := range []string{"policy_test.go", "php_json.go"} {
		tests, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		if err = os.WriteFile(filepath.Join(dir, name), tests, 0600); err != nil {
			return err
		}
	}
	test := func(data []byte) (bool, error) {
		if err := os.WriteFile(filepath.Join(dir, "policy.go"), data, 0600); err != nil {
			return false, err
		}
		cmd := exec.Command("go", "test", "-count=1", "-timeout=15s", "policy.go", "php_json.go", "policy_test.go")
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err == nil {
			return false, nil
		}
		if !bytes.Contains(out, []byte("--- FAIL: Test")) || bytes.Contains(out, []byte("test timed out")) {
			return false, fmt.Errorf("test runner failed: %w\n%s", err, out)
		}
		return true, nil
	}
	if failed, err := test(source); err != nil {
		return err
	} else if failed {
		return fmt.Errorf("unmodified tests failed")
	}
	set := token.NewFileSet()
	file, err := parser.ParseFile(set, "policy.go", source, 0)
	if err != nil {
		return err
	}
	swaps := map[token.Token]string{token.EQL: "!=", token.NEQ: "==", token.LSS: "<=", token.GTR: ">=", token.GEQ: ">", token.LEQ: "<", token.LAND: "||", token.LOR: "&&", token.SUB: "+", token.ADD: "-"}
	total, killed := 0, 0
	ast.Inspect(file, func(node ast.Node) bool {
		if err != nil {
			return false
		}
		var pos token.Pos
		var op token.Token
		switch n := node.(type) {
		case *ast.BinaryExpr:
			pos, op = n.OpPos, n.Op
		case *ast.UnaryExpr:
			pos, op = n.OpPos, n.Op
		default:
			return true
		}
		replacement, ok := swaps[op]
		if !ok && op != token.NOT {
			return true
		}
		location := set.Position(pos)
		changed := bytes.Clone(source[:location.Offset])
		changed = append(changed, replacement...)
		changed = append(changed, source[location.Offset+len(op.String()):]...)
		total++
		var failed bool
		failed, err = test(changed)
		if failed {
			killed++
		} else if err == nil {
			fmt.Printf("survived %s %s -> %s\n", location, op, replacement)
		}
		return true
	})
	if err != nil {
		return err
	}
	fmt.Printf("policy.go: %d of %d mutations detected\n", killed, total)
	if total == 0 || killed != total {
		return fmt.Errorf("policy mutations require a nonempty run with 100%% detection")
	}
	return nil
}
