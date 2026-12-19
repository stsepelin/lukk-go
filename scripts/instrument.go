//go:build mutation

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/format"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type pkg struct {
	Name, Dir, ImportPath              string
	GoFiles, TestGoFiles, XTestGoFiles []string
}

type mutant struct {
	ID           int
	File         string
	Line, Column int
	From, To     string
}

func (m mutant) String() string {
	return fmt.Sprintf("%s:%d:%d %s -> %s", m.File, m.Line, m.Column, m.From, m.To)
}

// Load the same build and type information as the integration suite. In
// particular, string concatenation has no valid subtraction counterpart.
func packages(set *token.FileSet) ([]pkg, types.Importer, error) {
	data, err := exec.Command("go", "list", "-tags=integration", "-json=Name,Dir,ImportPath,GoFiles,TestGoFiles,XTestGoFiles", "./...").Output()
	if err != nil {
		return nil, nil, err
	}
	var pkgs []pkg
	dec := json.NewDecoder(bytes.NewReader(data))
	for dec.More() {
		var p pkg
		if err := dec.Decode(&p); err != nil {
			return nil, nil, err
		}
		pkgs = append(pkgs, p)
	}
	exports, err := exec.Command("go", "list", "-tags=integration", "-deps", "-export", "-f", "{{.ImportPath}}={{.Export}}", "./...").Output()
	if err != nil {
		return nil, nil, err
	}
	paths := map[string]string{}
	for line := range strings.Lines(string(exports)) {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		paths[k] = v
	}
	imp := importer.ForCompiler(set, "gc", func(path string) (io.ReadCloser, error) { return os.Open(paths[path]) })
	return pkgs, imp, nil
}

// The overlay packages share the same process-wide selector. Mark each
// executed site once per binary so the baseline can index tests by reach.
const helpers = `package %s

import (
 "cmp"
 "fmt"
 "os"
 "strconv"
 "sync/atomic"
)
var lukkMutationID, _ = strconv.Atoi(os.Getenv("LUKK_MUTATION_ID"))
var lukkMutationSeen [%d]atomic.Bool
func lukkMutation(id int) bool {
 active:=lukkMutationID==id
 if (active || lukkMutationID==0) && !lukkMutationSeen[id].Swap(true) {
  fmt.Fprintln(os.Stderr,"LUKK_MUTATION_REACHED",id)
 }
 return active
}
func lukkFlip(id int, original bool) bool { return original != lukkMutation(id) }
func lukkAnd(id int, a bool, b func()bool) bool {
 if lukkMutation(id){return a||b()};return a&&b()
}
func lukkOr(id int, a bool, b func()bool) bool {
 if lukkMutation(id){return a&&b()};return a||b()
}
func lukkLT[T cmp.Ordered](id int,a,b T)bool{if lukkMutation(id){return a<=b};return a<b}
func lukkLE[T cmp.Ordered](id int,a,b T)bool{if lukkMutation(id){return a<b};return a<=b}
func lukkGT[T cmp.Ordered](id int,a,b T)bool{if lukkMutation(id){return a>=b};return a>b}
func lukkGE[T cmp.Ordered](id int,a,b T)bool{if lukkMutation(id){return a>b};return a>=b}
type lukkNumber interface{ ~int|~int8|~int16|~int32|~int64|~uint|~uint8|~uint16|~uint32|~uint64|~uintptr|~float32|~float64|~complex64|~complex128 }
func lukkAdd[T lukkNumber](id int,a,b T) T {if lukkMutation(id){return a-b};return a+b}
func lukkSub[T lukkNumber](id int,a,b T) T {if lukkMutation(id){return a+b};return a-b}
`

type operator struct{ replacement, fn string }

var operators = map[token.Token]operator{
	token.EQL: {"!=", "lukkFlip"}, token.NEQ: {"==", "lukkFlip"},
	token.LSS: {"<=", "lukkLT"}, token.LEQ: {"<", "lukkLE"}, token.GTR: {">=", "lukkGT"}, token.GEQ: {">", "lukkGE"},
	token.LAND: {"||", "lukkAnd"}, token.LOR: {"&&", "lukkOr"}, token.SUB: {"+", "lukkSub"}, token.ADD: {"-", "lukkAdd"}, token.NOT: {"remove", "lukkFlip"},
}

type instrumenter struct {
	set   *token.FileSet
	info  *types.Info
	sites []mutant
}

// Render nested expressions from the inside out. Keep the original argument
// order and defer the RHS of logical expressions to preserve short circuiting.
func (in *instrumenter) rewrite(file *ast.File, source []byte) []byte {
	base := in.set.File(file.Pos())
	var out bytes.Buffer
	last := 0
	var visit func(ast.Node) bool
	visit = func(node ast.Node) bool {
		var op token.Token
		var pos token.Pos
		var x, y ast.Expr
		switch n := node.(type) {
		case *ast.BinaryExpr:
			op, pos, x, y = n.Op, n.OpPos, n.X, n.Y
		case *ast.UnaryExpr:
			if n.Op != token.NOT {
				return true
			}
			op, pos, x = n.Op, n.OpPos, n.X
		default:
			return true
		}
		spec, ok := operators[op]
		if !ok {
			return true
		}
		tv := in.info.Types[node.(ast.Expr)]
		if tv.Value != nil {
			return true
		} // constants must remain valid in type and constant contexts
		if op == token.ADD || op == token.SUB {
			b, ok := tv.Type.Underlying().(*types.Basic)
			if !ok || b.Info()&types.IsNumeric == 0 {
				return true
			}
		}
		p := in.set.PositionFor(pos, false)
		id := len(in.sites) + 1
		in.sites = append(in.sites, mutant{id, p.Filename, p.Line, p.Column, op.String(), spec.replacement})
		out.Write(source[last:base.Offset(node.Pos())])
		fmt.Fprintf(&out, "%s(%d,", spec.fn, id)
		last = base.Offset(node.Pos())
		ast.Inspect(x, visit)
		if y != nil {
			out.Write(source[last:base.Offset(pos)])
			last = base.Offset(pos) + len(op.String())
			if spec.fn == "lukkFlip" {
				out.WriteString(op.String())
			} else {
				out.WriteByte(',')
			}
			if op == token.LAND || op == token.LOR {
				out.WriteString("func()bool{return (")
			}
			ast.Inspect(y, visit)
		}
		out.Write(source[last:base.Offset(node.End())])
		if op == token.LAND || op == token.LOR {
			out.WriteString(")}")
		}
		out.WriteByte(')')
		last = base.Offset(node.End())
		return false
	}
	ast.Inspect(file, visit)
	out.Write(source[last:])
	return out.Bytes()
}

func (in *instrumenter) overlay(dir string, pkgs []pkg, imp types.Importer) (string, error) {
	root, err := os.Getwd()
	if err != nil {
		return "", err
	}
	replace := map[string]string{}
	save := func(path string, data []byte) error {
		dest := filepath.Join(dir, fmt.Sprintf("source-%d.go", len(replace)))
		replace[path] = dest
		return os.WriteFile(dest, data, 0600)
	}
	for _, p := range pkgs {
		var files []*ast.File
		var sources [][]byte
		for _, name := range p.GoFiles {
			path := filepath.Join(p.Dir, name)
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return "", err
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return "", err
			}
			file, err := parser.ParseFile(in.set, filepath.ToSlash(rel), src, 0)
			if err != nil {
				return "", err
			}
			files = append(files, file)
			sources = append(sources, src)
		}
		in.info = &types.Info{Types: map[ast.Expr]types.TypeAndValue{}}
		cfg := types.Config{Importer: imp}
		if _, err := cfg.Check(p.ImportPath, in.set, files, in.info); err != nil {
			return "", err
		}
		for i, f := range files {
			src := in.rewrite(f, sources[i])
			if err := save(filepath.Join(p.Dir, p.GoFiles[i]), src); err != nil {
				return "", err
			}
		}
		helper, err := format.Source([]byte(fmt.Sprintf(helpers, p.Name, len(in.sites)+1)))
		if err != nil {
			return "", err
		}
		if err := save(filepath.Join(p.Dir, "zz_lukk_mutation.go"), helper); err != nil {
			return "", err
		}
	}
	data, err := json.Marshal(map[string]any{"Replace": replace})
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, "overlay.json")
	return path, os.WriteFile(path, data, 0600)
}
