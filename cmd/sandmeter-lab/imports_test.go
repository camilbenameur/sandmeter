package main

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const modulePath = "github.com/camilbenameur/sandmeter/"

// startsSandboxes lists the packages that start sandboxes or hold the image
// store. Of the lab, only setup.go may import them, so that a change of the
// engine's API is adapted in one file and the benchmark and the eval never
// learn how a sandbox is started.
var startsSandboxes = []string{
	"internal/engine",
	"internal/backend",
	"internal/image",
	"internal/prototype",
}

func isStarter(path string) bool {
	rel, ok := strings.CutPrefix(path, modulePath)
	if !ok {
		return false
	}
	for _, p := range startsSandboxes {
		if rel == p || strings.HasPrefix(rel, p+"/") {
			return true
		}
	}
	return false
}

func TestOnlySetupImportsWhatStartsSandboxes(t *testing.T) {
	dirs := []string{".", "../../internal/bench", "../../internal/agenteval"}
	setup := filepath.Join(".", "setup.go")
	sawSetup := false
	for _, dir := range dirs {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		if len(files) == 0 {
			t.Fatalf("no Go file in %s: the rule would check nothing", dir)
		}
		for _, file := range files {
			f, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
			if err != nil {
				t.Fatal(err)
			}
			for _, imp := range f.Imports {
				path, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					t.Fatal(err)
				}
				if !isStarter(path) {
					continue
				}
				if file == setup {
					sawSetup = true
					continue
				}
				t.Errorf("%s imports %s: only cmd/sandmeter-lab/setup.go may import the engine, a backend or the image store; the benchmark and the eval declare the small interfaces they need", file, path)
			}
		}
	}
	if !sawSetup {
		t.Error("setup.go imports none of them any more: the rule has lost its subject, or the list above is stale")
	}
}

func TestStartersAreRecognised(t *testing.T) {
	for path, want := range map[string]bool{
		modulePath + "internal/engine":            true,
		modulePath + "internal/backend/native":    true,
		modulePath + "internal/backend/gvisor":    true,
		modulePath + "internal/image":             true,
		modulePath + "internal/prototype/sandbox": true,
		modulePath + "internal/imageish":          false,
		modulePath + "internal/layout":            false,
		modulePath + "policy":                     false,
		"example.com/internal/engine":             false,
	} {
		if got := isStarter(path); got != want {
			t.Errorf("isStarter(%q) = %v, want %v", path, got, want)
		}
	}
	if _, err := os.Stat("setup.go"); err != nil {
		t.Fatal(err)
	}
}
