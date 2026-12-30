//go:build linux

package gvisor

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/claim"
	"github.com/camilbenameur/sandmeter/internal/layers"
	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
)

// standInCgroups makes plain files that cgroup.EnsureParent takes for a
// delegated parent, and returns its path.
func standInCgroups(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	parent := filepath.Join(root, "sandmeter")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{root, parent} {
		for name, content := range map[string]string{
			"cgroup.controllers":     "cpu memory pids",
			"cgroup.subtree_control": "cpu memory pids",
			"cgroup.procs":           "",
		} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	return parent
}

// The claim on a sandbox is held before the first part of its filesystem is
// made, and for as long as the sandbox lives.
func TestStartClaimsTheSandboxBeforeItMakesIt(t *testing.T) {
	t.Cleanup(func() { newStack, geteuid = layers.New, os.Geteuid })
	geteuid = func() int { return 0 }
	b := &Backend{opts: Options{StateDir: t.TempDir(), CgroupParent: standInCgroups(t)}}
	noFilesystem := errors.New("no filesystem")
	for _, failure := range []error{noFilesystem, nil} {
		var lock string
		newStack = func(dir string, _ []string, _ uint32, _ []byte) (*layers.Stack, error) {
			lock = dir + ".lock"
			if _, err := claim.Abandoned(lock); !errors.Is(err, claim.ErrHeld) {
				t.Errorf("the claim while the filesystem is made: %v, want ErrHeld", err)
			}
			return &layers.Stack{}, failure
		}
		s, err := b.Start(context.Background(), sandbox.Spec{Layers: []string{"image"}})
		if !errors.Is(err, failure) {
			t.Fatalf("Start: %v, want %v", err, failure)
		}
		_, err = claim.Abandoned(lock)
		if failure != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the claim after a failed Start: %v, want none", err)
			}
			continue
		}
		if !errors.Is(err, claim.ErrHeld) {
			t.Errorf("the claim of a live sandbox: %v, want ErrHeld", err)
		}
		if err := s.Stop(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
}
