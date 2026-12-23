package cgroup

import (
	"os"
	"path/filepath"
	"testing"
)

// TestSwapCaveat: a memory controller without memory.swap.max means that
// memory.max does not cover swap, and that is something to say.
func TestSwapCaveat(t *testing.T) {
	root := t.TempDir()
	if got := SwapCaveat(root); got != "" {
		t.Errorf("no memory controller below the root: %q", got)
	}
	group := filepath.Join(root, "a.slice")
	if err := os.Mkdir(group, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(group, "memory.max"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := SwapCaveat(root); got == "" {
		t.Error("swap accounting is off and nothing says so")
	}
	if err := os.WriteFile(filepath.Join(group, "memory.swap.max"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := SwapCaveat(root); got != "" {
		t.Errorf("swap accounting is on: %q", got)
	}
}
