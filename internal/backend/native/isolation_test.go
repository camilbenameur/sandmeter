//go:build linux

package native

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The files whose names start with "legacy" are the first native backend. The
// other files are the new one and share the package with it only until the
// first can be deleted: nothing in them may use what the first declares or
// the packages only the first needs.

// legacyNames are the package-level identifiers declared by the legacy files.
// They are listed here, and the test below checks that the list is complete,
// so that a name added to a legacy file is added here too.
var legacyNames = []string{
	"Options", "IDRange", "Backend", "New", "Host", "ProbeHost", "Sandbox", "run", "exitCode", "hostnameOr",
	"envOr", "newID", "checkTraversable", "InitArg", "configFD", "errorFD", "initConfig", "writableDirs", "Init",
	"initMain", "lookPath", "mount", "setupRoot", "maskProc", "setupDev", "loopbackUp", "pivot", "errNoCapLast",
	"keptCaps", "KeptCapabilityNames", "capLast", "dropCapabilities",
}

// forbiddenImports are packages the new files must not use: the network
// plumbing and the prototype that only the first backend needs.
var forbiddenImports = []string{
	"github.com/camilbenameur/sandmeter/internal/netpolicy",
	"github.com/camilbenameur/sandmeter/internal/vnet",
	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox",
	"github.com/vishvananda/",
}

func parseDir(t *testing.T) (legacy, current map[string]*ast.File) {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	legacy, current = map[string]*ast.File{}, map[string]*ast.File{}
	fset := token.NewFileSet()
	for _, name := range files {
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(name, "legacy") {
			legacy[name] = f
		} else {
			current[name] = f
		}
	}
	if len(legacy) == 0 || len(current) == 0 {
		t.Fatalf("%d legacy files and %d others", len(legacy), len(current))
	}
	return legacy, current
}

// declared returns the package-level identifiers of a file.
func declared(f *ast.File) []string {
	var out []string
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil {
				out = append(out, d.Name.Name)
			}
		case *ast.GenDecl:
			for _, s := range d.Specs {
				switch s := s.(type) {
				case *ast.TypeSpec:
					out = append(out, s.Name.Name)
				case *ast.ValueSpec:
					for _, n := range s.Names {
						out = append(out, n.Name)
					}
				}
			}
		}
	}
	return out
}

func TestLegacyNameListIsComplete(t *testing.T) {
	legacy, _ := parseDir(t)
	have := map[string]bool{}
	for _, f := range legacy {
		for _, n := range declared(f) {
			if n != "_" && n != "init" {
				have[n] = true
			}
		}
	}
	listed := map[string]bool{}
	for _, n := range legacyNames {
		listed[n] = true
	}
	var missing []string
	for n := range have {
		if !listed[n] {
			missing = append(missing, n)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("legacy files declare names that legacyNames does not list: %v", missing)
	}
}

func TestNewFilesDoNotDeclareLegacyNames(t *testing.T) {
	_, current := parseDir(t)
	legacyName := map[string]bool{}
	for _, n := range legacyNames {
		legacyName[n] = true
	}
	for name, f := range current {
		for _, n := range declared(f) {
			if legacyName[n] {
				t.Errorf("%s declares %s, a name of the first backend", name, n)
			}
		}
	}
}

func TestNewFilesDoNotUseTheFirstBackend(t *testing.T) {
	_, current := parseDir(t)
	legacyName := map[string]bool{}
	for _, n := range legacyNames {
		legacyName[n] = true
	}
	for name, f := range current {
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			for _, bad := range forbiddenImports {
				if path == bad || strings.HasSuffix(bad, "/") && strings.HasPrefix(path, bad) {
					t.Errorf("%s imports %s, which only the first backend needs", name, path)
				}
			}
		}
		for _, u := range pkgLevelUses(f, legacyName) {
			t.Errorf("%s uses %s, which the first backend declares", name, u)
		}
	}
}

// pkgLevelUses returns the legacy names that an identifier of the file refers
// to at package level: identifiers that are neither the field of a selector,
// nor a key of a composite literal, nor declared locally in the file.
func pkgLevelUses(f *ast.File, legacy map[string]bool) []string {
	local := map[string]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			if n.Tok == token.DEFINE {
				for _, l := range n.Lhs {
					if id, ok := l.(*ast.Ident); ok {
						local[id.Name] = true
					}
				}
			}
		case *ast.ValueSpec:
			for _, id := range n.Names {
				local[id.Name] = true
			}
		case *ast.Field:
			for _, id := range n.Names {
				local[id.Name] = true
			}
		case *ast.RangeStmt:
			for _, e := range []ast.Expr{n.Key, n.Value} {
				if id, ok := e.(*ast.Ident); ok {
					local[id.Name] = true
				}
			}
		}
		return true
	})
	var used []string
	skip := map[*ast.Ident]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			skip[n.Sel] = true
		case *ast.KeyValueExpr:
			if id, ok := n.Key.(*ast.Ident); ok {
				skip[id] = true
			}
		case *ast.FuncDecl:
			skip[n.Name] = true
		}
		return true
	})
	seen := map[string]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && legacy[id.Name] && !skip[id] && !local[id.Name] && !seen[id.Name] {
			seen[id.Name] = true
			used = append(used, id.Name)
		}
		return true
	})
	return used
}

func TestTheGuardCatchesAUse(t *testing.T) {
	src := "package native\nfunc f() { _ = lookPath(\"x\") }\nfunc g() { x := 1; _ = x }\n"
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := pkgLevelUses(f, map[string]bool{"lookPath": true, "x": true})
	if len(got) != 1 || got[0] != "lookPath" {
		t.Errorf("uses found: %v, want [lookPath]", got)
	}
}
