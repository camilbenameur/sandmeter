//go:build linux

package gvisor

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The first backend of this package stays in the files whose names start with
// "legacy" until the engine moves to the new one. The files of the new backend
// share nothing with it: they do not import what it imports for the routed
// network or for the prototype's contract, and they do not name anything it
// declares.

const modulePath = "github.com/camilbenameur/sandmeter/"

// forbidden says whether an import path is one the new files may not use.
func forbidden(path string) bool {
	switch {
	case path == modulePath+"internal/netpolicy", path == modulePath+"internal/vnet":
		return true
	case strings.HasPrefix(path, modulePath+"internal/prototype/"):
		return true
	case strings.HasPrefix(path, "github.com/vishvananda/"):
		return true
	}
	return false
}

func parseDir(t *testing.T) (legacy, current map[string]*ast.File) {
	t.Helper()
	fset := token.NewFileSet()
	legacy, current = map[string]*ast.File{}, map[string]*ast.File{}
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		f, err := parser.ParseFile(fset, name, nil, parser.ParseComments)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if strings.HasPrefix(name, "legacy") {
			legacy[name] = f
		} else {
			current[name] = f
		}
	}
	if len(legacy) == 0 || len(current) == 0 {
		t.Fatalf("%d legacy files and %d others: the test looks at the wrong directory", len(legacy), len(current))
	}
	return legacy, current
}

func TestNewFilesDoNotImportWhatTheLegacyBackendDoes(t *testing.T) {
	_, current := parseDir(t)
	for name, f := range current {
		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if forbidden(path) {
				t.Errorf("%s imports %s", name, path)
			}
		}
	}
}

func TestNewFilesDoNotNameAnythingTheLegacyBackendDeclares(t *testing.T) {
	legacy, current := parseDir(t)
	declared := map[string]bool{}
	for _, f := range legacy {
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil {
					declared[d.Name.Name] = true
				}
			case *ast.GenDecl:
				for _, s := range d.Specs {
					switch s := s.(type) {
					case *ast.TypeSpec:
						declared[s.Name.Name] = true
					case *ast.ValueSpec:
						for _, n := range s.Names {
							declared[n.Name] = true
						}
					}
				}
			}
		}
	}
	for _, must := range []string{"New", "Options", "Backend", "Sandbox", "ociConfig", "ociSeccomp", "newNamedNetns"} {
		if !declared[must] {
			t.Fatalf("the legacy files no longer declare %s: this test is out of date", must)
		}
	}
	// An identifier that a file uses and does not declare itself is
	// unresolved at the level of the file: that is how a use of a name from
	// another file of the package shows. Names the new files declare
	// themselves are resolved in their own file, or are declared in another
	// new file and never in a legacy one, which the loop below checks too.
	var found []string
	own := map[string]string{}
	for name, f := range current {
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil {
					own[d.Name.Name] = name
				}
			case *ast.GenDecl:
				for _, s := range d.Specs {
					switch s := s.(type) {
					case *ast.TypeSpec:
						own[s.Name.Name] = name
					case *ast.ValueSpec:
						for _, n := range s.Names {
							own[n.Name] = name
						}
					}
				}
			}
		}
	}
	for name, f := range current {
		for _, id := range f.Unresolved {
			if declared[id.Name] {
				found = append(found, name+": "+id.Name)
			}
		}
	}
	for n, file := range own {
		if declared[n] {
			found = append(found, file+" declares "+n)
		}
	}
	sort.Strings(found)
	if len(found) > 0 {
		t.Errorf("the new files use what the legacy files declare:\n%s", strings.Join(found, "\n"))
	}
}

// The integration tests are files of this directory too, behind a tag: they
// are held to the same rules.
func TestIntegrationFilesFollowTheSameRules(t *testing.T) {
	names, _ := filepath.Glob("integration*_test.go")
	for _, name := range names {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"internal/netpolicy", "internal/vnet", "internal/prototype", "vishvananda"} {
			if strings.Contains(string(src), bad) {
				t.Errorf("%s mentions %s", name, bad)
			}
		}
	}
}
