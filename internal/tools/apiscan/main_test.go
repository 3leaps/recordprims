package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakes are type-checked in order; each may import the earlier ones.
var fakes = [][2]string{
	{"github.com/3leaps/fakeprims/x", `package x
type T struct{ N int }
type Scheme string
type I interface{ M() }
type ID = string
type Fn = func(int) error
type Ints = []int
type G[P any] = []P
type C interface{ ~int }
func New() T { return T{} }`},
	{module + "/internal/w", `package w
import (
	"github.com/3leaps/fakeprims/x"
	cp "github.com/3leaps/fakeprims/x"
)
type Alias = cp.T
type IDAlias = cp.ID
type Wrap struct{ Inner x.T }
type Hidden struct{ inner x.T }
type Embeds struct{ x.T }
func Use() int { return x.New().N }`},
}

type mapImporter map[string]*types.Package

func (m mapImporter) Import(path string) (*types.Package, error) { return m[path], nil }

func check(t *testing.T, imp mapImporter, fset *token.FileSet, path, src string) (*types.Package, []*ast.File, *types.Info) {
	t.Helper()
	f, err := parser.ParseFile(fset, path+".go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	files := []*ast.File{f}
	info := &types.Info{
		Types: make(map[ast.Expr]types.TypeAndValue),
		Defs:  make(map[*ast.Ident]types.Object),
	}
	pkg, err := (&types.Config{GoVersion: "go1.26.0", Importer: imp}).Check(path, fset, files, info)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return pkg, files, info
}

func scanRoot(t *testing.T, body string) []string {
	t.Helper()
	fset := token.NewFileSet()
	imp := mapImporter{}
	for _, f := range fakes {
		pkg, _, _ := check(t, imp, fset, f[0], f[1])
		imp[f[0]] = pkg
	}
	src := `package recordprims
import (
	cp "github.com/3leaps/fakeprims/x"
	. "github.com/3leaps/fakeprims/x"
	"` + module + `/internal/w"
)
var _ = cp.New
var _ = New
var _ = w.Use
` + body
	pkg, files, info := check(t, imp, fset, module, src)
	return scan(pkg, files, info)
}

func TestLeaks(t *testing.T) {
	for name, body := range map[string]string{
		"aliased import":           `func F() cp.T { return cp.T{} }`,
		"dot import":               `func F(T) {}`,
		"internal alias":           `func F() w.Alias { return w.Alias{} }`,
		"internal wrapper":         `func F() w.Wrap { return w.Wrap{} }`,
		"embedded field":           `func F() w.Embeds { return w.Embeds{} }`,
		"exported field":           `type S struct{ X *cp.T }`,
		"unexported type":          `type s struct{ X []cp.T }; func F() s { return s{} }`,
		"method result":            `type S struct{}; func (S) M() map[string]cp.T { return nil }`,
		"pointer method":           `type S struct{}; func (*S) M(chan cp.I) {}`,
		"interface method":         `type J interface{ M() cp.I }`,
		"type alias":               `type A = cp.T`,
		"defined type":             `type D cp.T`,
		"variable":                 `var V cp.T`,
		"generic constraint":       `func F[P interface{ ~int | cp.T }]() {}`,
		"sibling alias to basic":   `func F() cp.ID { return "" }`,
		"local alias of alias":     `type A = cp.ID`,
		"sibling alias to func":    `func F(cp.Fn) {}`,
		"sibling alias to slice":   `var V cp.Ints`,
		"generic sibling alias":    `func F() cp.G[int] { return nil }`,
		"internal alias of alias":  `func F() w.IDAlias { return "" }`,
		"unused type param":        `type Box[P cp.C] struct{}`,
		"private field param":      `type Box[P cp.C] struct{ v P }`,
		"alias type param":         `type A[P cp.C] = []int`,
		"alias defined constraint": `type A[P cp.Scheme] = []int`,
		"alias union constraint":   `type A[P ~int | cp.Scheme] = []int`,
		"sibling alias constraint": `type Box[P cp.ID] struct{}`,
		"instantiated generic":     `type Box[P cp.C] struct{}; func F() Box[int] { return Box[int]{} }`,
		"nested constraint":        `type Box[P interface{ ~int; M() cp.T }] struct{}`,
		"func type parameter":      `type H func(cp.T)`,
	} {
		if hits := scanRoot(t, body); len(hits) == 0 {
			t.Errorf("%s: leak not reported", name)
		} else if !strings.Contains(hits[0], "fakeprims") {
			t.Errorf("%s: wrong report %q", name, hits[0])
		}
	}
}

func TestAliasTypeParamDeterministicAcross200Runs(t *testing.T) {
	for i := range 200 {
		hits := scanRoot(t, `type A[P cp.Scheme] = []int`)
		if len(hits) == 0 {
			t.Fatalf("iteration %d: alias type param leak not reported", i)
		}
		if !strings.Contains(hits[0], "fakeprims") {
			t.Fatalf("iteration %d: wrong report %q", i, hits[0])
		}
	}
}

func TestInternalUseIsClean(t *testing.T) {
	for name, body := range map[string]string{
		"unexported func":     `func f() cp.T { return cp.T{} }`,
		"unexported field":    `type S struct{ x cp.T }`,
		"hidden wrapper":      `func F() w.Hidden { return w.Hidden{} }`,
		"unexported method":   `type S struct{}; func (S) m() cp.T { return cp.T{} }`,
		"value through int":   `func F() int { return w.Use() }`,
		"unexported alias":    `type a = cp.ID; func f() a { return "" }`,
		"clean generic type":  `type Box[P any] struct{ v P }; func F() Box[int] { return Box[int]{} }`,
		"clean generic alias": `type A[P comparable] = []P`,
		"private generic":     `type box[P cp.C] struct{ v P }`,
		"private alias param": `type a[P cp.Scheme] = []int`,
		"basic through alias": `func F() string { var x cp.ID; return x }`,
	} {
		if hits := scanRoot(t, body); len(hits) != 0 {
			t.Errorf("%s: false report %v", name, hits)
		}
	}
}

func TestDecodeListLongRecord(t *testing.T) {
	// One record larger than bufio.Scanner's 64 KiB default token.
	files := make([]string, 4000)
	for i := range files {
		files[i] = fmt.Sprintf("file_with_a_long_name_%05d.go", i)
	}
	big, _ := json.Marshal(listed{ImportPath: module, Dir: "/r", GoFiles: files})
	if len(big) <= 64<<10 {
		t.Fatalf("record is %d bytes, want over 64 KiB", len(big))
	}
	small, _ := json.Marshal(listed{ImportPath: module + "/x", Dir: "/r/x", GoFiles: []string{"x.go"}})
	pkgs, err := decodeList(bytes.NewReader(append(append(big, '\n'), small...)))
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 2 || len(pkgs[0].GoFiles) != 4000 || pkgs[1].ImportPath != module+"/x" {
		t.Fatalf("got %d packages", len(pkgs))
	}
}

func TestDecodeListRefuses(t *testing.T) {
	for name, in := range map[string]string{
		"empty":          ``,
		"truncated":      `{"ImportPath":"a","Dir":"/a","GoFiles":["a.go"]`,
		"garbage":        `{"ImportPath":"a","Dir":"/a"} not json`,
		"no import path": `{"Dir":"/a","GoFiles":["a.go"]}`,
		"no directory":   `{"ImportPath":"a","GoFiles":["a.go"]}`,
		"line format":    "a\t/a\ta.go",
	} {
		if _, err := decodeList(strings.NewReader(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestScanRustDetectsSiblingLeaksAndSkipsTarget(t *testing.T) {
	dir := t.TempDir()
	srcDir := filepath.Join(dir, "recordprims", "src")
	targetDir := filepath.Join(dir, "recordprims", "target")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Leak inside target/ must be ignored.
	if err := os.WriteFile(filepath.Join(targetDir, "gen.rs"), []byte("pub use canonprims::Limits;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Clean public items (including own-crate paths and private sibling imports) pass.
	cleanSrc := "use canonprims::Limits;\npub fn ok(_: recordprims::Store) -> usize { 1 }\n"
	if err := os.WriteFile(filepath.Join(srcDir, "lib.rs"), []byte(cleanSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	n, hits, err := scanRust(dir)
	if err != nil || n != 1 || len(hits) != 0 {
		t.Fatalf("clean scanRust = (%d, %v, %v), want (1, [], nil)", n, hits, err)
	}

	leakSrc := strings.Join([]string{
		"pub use canonprims::Limits;",
		"pub extern crate fsprims;",
		"pub use {recordprims::Store, canonprims_json::Value};",
		"pub fn mixed(_: recordprims::Store, _: canonprims::Limits) {}",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(srcDir, "leaks.rs"), []byte(leakSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	n, hits, err = scanRust(dir)
	if err != nil || n != 2 || len(hits) != 4 {
		t.Fatalf("leak scanRust = (%d, %d hits, %v), want (2, 4 hits, nil)", n, len(hits), err)
	}
}

func TestScanRustFailsClosedOnTraversalAndDiscoveryErrors(t *testing.T) {
	dir := t.TempDir()

	// 1. Missing directory.
	if _, _, err := scanRust(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing crates dir succeeded, want error")
	}

	// 2. Non-directory path.
	filePath := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(filePath, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := scanRust(filePath); err == nil {
		t.Fatal("file path succeeded, want error")
	}

	// 3. Empty directory (or only target/*.rs) with zero crate source files.
	emptyCrates := filepath.Join(dir, "empty")
	if err := os.MkdirAll(filepath.Join(emptyCrates, "target"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(emptyCrates, "target", "only_target.rs"), []byte("pub fn f() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := scanRust(emptyCrates); err == nil {
		t.Fatal("empty crates dir succeeded, want error")
	}

	// 4. Non-regular .rs entry (directory named bad.rs) fails closed.
	badCrates := filepath.Join(dir, "bad")
	if err := os.MkdirAll(filepath.Join(badCrates, "src", "bad.rs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badCrates, "src", "lib.rs"), []byte("pub fn ok() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := scanRust(badCrates); err == nil {
		t.Fatal("directory named bad.rs succeeded, want error")
	}
}
