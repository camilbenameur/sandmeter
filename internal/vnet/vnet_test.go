//go:build linux

package vnet

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/claim"
)

// An index belongs to its sandbox until the network of that sandbox is gone:
// it is held while the sandbox lives and while a collector removes what a dead
// one left, and is not used again in between.
func TestAnIndexIsHeldUntilItsNetworkIsClosed(t *testing.T) {
	bin, state := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "nft"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	reserve := func(want int) *claim.Claim {
		t.Helper()
		i, c, err := reserveIndex(state)
		if err != nil {
			t.Fatal(err)
		}
		if i != want {
			t.Fatalf("index %d, want %d", i, want)
		}
		return c
	}
	first := filepath.Join(state, "net", "0")
	owner := reserve(0)
	if _, err := claim.Abandoned(first); !errors.Is(err, claim.ErrHeld) {
		t.Errorf("the index of a live sandbox: %v, want ErrHeld", err)
	}
	owner.Close() // as when it is killed

	reserve(1)
	collector, err := claim.Abandoned(first)
	if err != nil {
		t.Fatal(err)
	}
	reserve(2)

	(&Pair{Table: "sandmeter_0", claim: collector}).Close()
	if _, err := os.Lstat(first); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the closed network kept its index: %v", err)
	}
	reserve(0)
}

// The table is deleted also when nft was not seen to load it: a cancel can
// kill nft after the kernel has taken the script.
func TestCloseDeletesTheTableOfAFailedLoad(t *testing.T) {
	bin := t.TempDir()
	calls := filepath.Join(bin, "calls")
	stub := "#!/bin/sh\necho \"$@\" >>'" + calls + "'\n"
	if err := os.WriteFile(filepath.Join(bin, "nft"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)

	(&Pair{Table: "sandmeter_0"}).Close()

	got, err := os.ReadFile(calls)
	if err != nil || strings.TrimSpace(string(got)) != "delete table inet sandmeter_0" {
		t.Errorf("nft calls %q, %v", got, err)
	}
}
