// Command apiscan fails when a sibling prim's type is reachable from
// recordprims' exported Go or Rust API (repository-classes P7, rule 2).
//
// For Go, it type-checks every non-internal package from source and walks the
// types reachable from each exported object: signatures, exported and embedded
// struct fields, interface methods, exported methods, type arguments, and the
// declared constraints of generic types, aliases and functions. Alias chains
// are walked one step at a time, so an alias declared in a sibling is reported
// and an import alias or a re-export through an internal package is still seen.
//
// When -crates <dir> is given, it also walks Rust sources under <dir> (skipping
// target/ directories), failing closed on any traversal/read error or empty
// file set and refusing any public re-export or public item signature naming a
// sibling *prims crate. Standard library only.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

const module = "github.com/3leaps/recordprims"

var (
	sibling           = regexp.MustCompile(`^github\.com/3leaps/[a-z0-9-]*prims(/|$)`)
	rustReexportLine  = regexp.MustCompile(`^\s*pub(\([a-z]+\))?\s+(use|extern\s+crate)\s+`)
	rustItemSigLine   = regexp.MustCompile(`^\s*pub(\([a-z]+\))?\s+(fn|struct|enum|trait|type|const|static)\b`)
	rustSiblingPath   = regexp.MustCompile(`\b([a-z0-9_]*prims(?:_[a-z0-9_]+)?)::`)
	rustExternSibling = regexp.MustCompile(`\bextern\s+crate\s+([a-z0-9_]*prims(?:_[a-z0-9_]+)?)\b`)
)

// listed is one package from `go list -json`.
type listed struct {
	ImportPath string
	Dir        string
	GoFiles    []string
	Module     *struct {
		GoVersion string
	}
}

type rustHit struct {
	path string
	line int
	text string
}

func main() {
	cratesDir := flag.String("crates", "", "optional Rust crates directory to scan")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "apiscan: unexpected arguments: %v\n", flag.Args())
		os.Exit(2)
	}

	cmd := exec.Command("go", "list", "-mod=readonly", "-json", "./...")
	cmd.Env = append(os.Environ(), "GOENV=off", "GOWORK=off", "GOFLAGS=", "GODEBUG=gotypesalias=1")
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		fmt.Fprintln(os.Stderr, "apiscan: go list:", err)
		os.Exit(2)
	}
	pkgs, err := decodeList(bytes.NewReader(out))
	if err != nil {
		fmt.Fprintln(os.Stderr, "apiscan:", err)
		os.Exit(2)
	}
	fset := token.NewFileSet()
	imp := importer.ForCompiler(fset, "source", nil)
	failed := false
	checked := 0
	for _, lp := range pkgs {
		if strings.Contains(lp.ImportPath+"/", "/internal/") {
			continue
		}
		if lp.Module == nil || lp.Module.GoVersion == "" {
			fmt.Fprintf(os.Stderr, "apiscan: package %s has no module GoVersion\n", lp.ImportPath)
			os.Exit(2)
		}
		goVer := "go" + strings.TrimPrefix(lp.Module.GoVersion, "go")
		var files []*ast.File
		for _, name := range lp.GoFiles {
			f, err := parser.ParseFile(fset, filepath.Join(lp.Dir, name), nil, 0)
			if err != nil {
				fmt.Fprintln(os.Stderr, "apiscan:", err)
				os.Exit(2)
			}
			files = append(files, f)
		}
		info := &types.Info{
			Types: make(map[ast.Expr]types.TypeAndValue),
			Defs:  make(map[*ast.Ident]types.Object),
		}
		pkg, err := (&types.Config{GoVersion: goVer, Importer: imp}).Check(lp.ImportPath, fset, files, info)
		if err != nil {
			fmt.Fprintln(os.Stderr, "apiscan:", err)
			os.Exit(2)
		}
		checked++
		for _, hit := range scan(pkg, files, info) {
			fmt.Fprintf(os.Stderr, "api-scan: Go package %s exposes %s\n", lp.ImportPath, hit)
			failed = true
		}
	}
	if checked == 0 {
		fmt.Fprintln(os.Stderr, "apiscan: no non-internal Go packages found")
		os.Exit(2)
	}

	rsChecked := 0
	if *cratesDir != "" {
		n, rsHits, err := scanRust(*cratesDir)
		if err != nil {
			fmt.Fprintln(os.Stderr, "apiscan: rust scan:", err)
			os.Exit(2)
		}
		rsChecked = n
		for _, h := range rsHits {
			fmt.Fprintf(os.Stderr, "api-scan: Rust public API names a sibling crate in %s:\n  %d:%s\n", h.path, h.line, h.text)
			failed = true
		}
	}

	if failed {
		os.Exit(1)
	}
	if *cratesDir != "" {
		fmt.Printf("[ok] apiscan (%d go packages, %d rust files)\n", checked, rsChecked)
	} else {
		fmt.Printf("[ok] apiscan (%d go packages)\n", checked)
	}
}

func scanRust(cratesDir string) (int, []rustHit, error) {
	st, err := os.Stat(cratesDir)
	if err != nil {
		return 0, nil, err
	}
	if !st.IsDir() {
		return 0, nil, fmt.Errorf("%s: not a directory", cratesDir)
	}
	var (
		rsCount int
		hits    []rustHit
	)
	err = filepath.WalkDir(cratesDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if d.Name() == "target" {
				return filepath.SkipDir
			}
			if strings.HasSuffix(d.Name(), ".rs") {
				return fmt.Errorf("%s: expected regular Rust source file, got directory", path)
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".rs") {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s: expected regular Rust source file, got %s", path, d.Type())
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rsCount++
		hits = append(hits, scanRustSource(filepath.ToSlash(path), string(data))...)
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	if rsCount == 0 {
		return 0, nil, fmt.Errorf("%s: no Rust source files found", cratesDir)
	}
	return rsCount, hits, nil
}

func scanRustSource(path, src string) []rustHit {
	var hits []rustHit
	lines := strings.Split(src, "\n")
	for i, raw := range lines {
		line := strings.TrimSuffix(raw, "\r")
		if rustReexportLine.MatchString(line) && namesSiblingRustCrate(line, true) {
			hits = append(hits, rustHit{path: path, line: i + 1, text: line})
			continue
		}
		if rustItemSigLine.MatchString(line) && namesSiblingRustCrate(line, false) {
			hits = append(hits, rustHit{path: path, line: i + 1, text: line})
		}
	}
	return hits
}

func namesSiblingRustCrate(line string, includeExtern bool) bool {
	for _, m := range rustSiblingPath.FindAllStringSubmatch(line, -1) {
		if isSiblingRustCrate(m[1]) {
			return true
		}
	}
	if includeExtern {
		for _, m := range rustExternSibling.FindAllStringSubmatch(line, -1) {
			if isSiblingRustCrate(m[1]) {
				return true
			}
		}
	}
	return false
}

func isSiblingRustCrate(ident string) bool {
	return ident != "recordprims" && !strings.HasPrefix(ident, "recordprims_")
}

// decodeList reads the concatenated JSON objects `go list -json` prints. It
// has no record size limit, and any decode error, a record without an import
// path or directory, or an empty listing is an error, never a skip.
func decodeList(r io.Reader) ([]listed, error) {
	dec := json.NewDecoder(r)
	var pkgs []listed
	for {
		var lp listed
		err := dec.Decode(&lp)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("go list output: %w", err)
		}
		if lp.ImportPath == "" || lp.Dir == "" {
			return nil, fmt.Errorf("go list output: record without import path or directory")
		}
		pkgs = append(pkgs, lp)
	}
	if len(pkgs) == 0 {
		return nil, fmt.Errorf("go list output: no packages")
	}
	return pkgs, nil
}

// scan returns one line per exported object that reaches a sibling type.
func scan(pkg *types.Package, files []*ast.File, info *types.Info) []string {
	var hits []string
	reported := map[string]bool{}
	scope := pkg.Scope()
	for _, name := range scope.Names() {
		obj := scope.Lookup(name)
		if !obj.Exported() {
			continue
		}
		w := walker{seen: map[types.Type]bool{}}
		w.typ(obj.Type())
		if w.hit != "" {
			reported[name] = true
			hits = append(hits, fmt.Sprintf("sibling type %s via %s", w.hit, name))
		}
	}
	if info == nil {
		return hits
	}
	for _, f := range files {
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				if d.Tok != token.TYPE {
					continue
				}
				for _, s := range d.Specs {
					ts, ok := s.(*ast.TypeSpec)
					if !ok || !ts.Name.IsExported() || reported[ts.Name.Name] {
						continue
					}
					w := walker{seen: map[types.Type]bool{}}
					if obj := info.Defs[ts.Name]; obj != nil {
						w.typ(obj.Type())
					}
					w.typeParamsAST(ts.TypeParams, info)
					if w.hit != "" {
						reported[ts.Name.Name] = true
						hits = append(hits, fmt.Sprintf("sibling type %s via %s", w.hit, ts.Name.Name))
					}
				}
			case *ast.FuncDecl:
				if d.Recv != nil || !d.Name.IsExported() || reported[d.Name.Name] {
					continue
				}
				w := walker{seen: map[types.Type]bool{}}
				w.typeParamsAST(d.Type.TypeParams, info)
				if w.hit != "" {
					reported[d.Name.Name] = true
					hits = append(hits, fmt.Sprintf("sibling type %s via %s", w.hit, d.Name.Name))
				}
			}
		}
	}
	return hits
}

func (w *walker) typeParamsAST(fl *ast.FieldList, info *types.Info) {
	if fl == nil || w.hit != "" {
		return
	}
	for _, field := range fl.List {
		for _, ident := range field.Names {
			if obj := info.Defs[ident]; obj != nil {
				w.typ(obj.Type())
			}
		}
		if tv, ok := info.Types[field.Type]; ok && tv.Type != nil {
			w.typ(tv.Type)
		}
		if w.hit != "" {
			return
		}
	}
}

type walker struct {
	seen map[types.Type]bool
	hit  string
}

func (w *walker) typ(t types.Type) {
	if t == nil || w.hit != "" {
		return
	}
	// Walk an alias chain one step at a time: an alias declared in a sibling
	// package is that sibling's API even when it names a basic type.
	for {
		a, ok := t.(*types.Alias)
		if !ok {
			break
		}
		if p := a.Obj().Pkg(); p != nil && isSibling(p.Path()) {
			w.hit = a.String()
			return
		}
		for i := 0; i < a.TypeArgs().Len(); i++ {
			w.typ(a.TypeArgs().At(i))
		}
		w.constraints(a.TypeParams())
		w.constraints(a.Origin().TypeParams())
		if w.hit != "" {
			return
		}
		t = a.Rhs()
	}
	if w.seen[t] {
		return
	}
	w.seen[t] = true
	switch t := t.(type) {
	case *types.Named:
		for i := 0; i < t.TypeArgs().Len(); i++ {
			w.typ(t.TypeArgs().At(i))
		}
		path := ""
		if p := t.Obj().Pkg(); p != nil {
			path = p.Path()
		}
		if isSibling(path) {
			w.hit = t.String()
			return
		}
		if path != module && !strings.HasPrefix(path, module+"/") {
			return // standard library or another third party
		}
		// A declared constraint is API even when its parameter is unused or
		// only reaches a private field.
		w.constraints(t.Origin().TypeParams())
		w.typ(t.Underlying())
		for _, recv := range []types.Type{t, types.NewPointer(t)} {
			ms := types.NewMethodSet(recv)
			for i := 0; i < ms.Len(); i++ {
				if ms.At(i).Obj().Exported() {
					w.typ(ms.At(i).Type())
				}
			}
		}
	case *types.Pointer:
		w.typ(t.Elem())
	case *types.Slice:
		w.typ(t.Elem())
	case *types.Array:
		w.typ(t.Elem())
	case *types.Map:
		w.typ(t.Key())
		w.typ(t.Elem())
	case *types.Chan:
		w.typ(t.Elem())
	case *types.Signature:
		w.tuple(t.Params())
		w.tuple(t.Results())
		w.constraints(t.TypeParams())
	case *types.Struct:
		for i := 0; i < t.NumFields(); i++ {
			f := t.Field(i)
			if !f.Exported() && !f.Embedded() {
				continue
			}
			// A struct copied from a sibling (type D sibling.T) keeps the
			// sibling's field objects.
			if w.owned(f, t) {
				return
			}
			w.typ(f.Type())
		}
	case *types.Interface:
		for i := 0; i < t.NumEmbeddeds(); i++ {
			w.typ(t.EmbeddedType(i))
		}
		for i := 0; i < t.NumMethods(); i++ {
			m := t.Method(i)
			if !m.Exported() {
				continue
			}
			if w.owned(m, t) {
				return
			}
			w.typ(m.Type())
		}
	case *types.Union:
		for i := 0; i < t.Len(); i++ {
			w.typ(t.Term(i).Type())
		}
	case *types.TypeParam:
		w.typ(t.Constraint())
	}
}

// owned records a hit when obj, a field or method of t, was declared in a
// sibling package.
func (w *walker) owned(obj types.Object, t types.Type) bool {
	if p := obj.Pkg(); p != nil && isSibling(p.Path()) {
		w.hit = fmt.Sprintf("%s (member %s of %s)", p.Path(), obj.Name(), t)
		return true
	}
	return false
}

func isSibling(path string) bool {
	return sibling.MatchString(path) && path != module && !strings.HasPrefix(path, module+"/")
}

func (w *walker) constraints(l *types.TypeParamList) {
	for i := 0; i < l.Len(); i++ {
		w.typ(l.At(i).Constraint())
	}
}

func (w *walker) tuple(t *types.Tuple) {
	for i := 0; i < t.Len(); i++ {
		w.typ(t.At(i).Type())
	}
}
