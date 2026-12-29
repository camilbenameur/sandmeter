//go:build linux

package vnet

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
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

func TestReclaimTakesTheNetworksOfDeadOwnersOnly(t *testing.T) {
	state := t.TempDir()
	if removed, unknown, err := reclaim(state, nil); err != nil || removed != nil || unknown != nil {
		t.Errorf("before the first network: %v, %q, %v", removed, unknown, err)
	}
	var claims []*claim.Claim
	for range 4 {
		_, c, err := reserveIndex(state)
		if err != nil {
			t.Fatal(err)
		}
		claims = append(claims, c)
	}
	defer claims[1].Close()
	for _, i := range []int{0, 2, 3} {
		claims[i].Close()
	}
	dir := filepath.Join(state, "net")
	if err := os.WriteFile(filepath.Join(dir, "4"), []byte("4242\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Not names of an index, whatever they hold.
	for _, name := range []string{"05", "+6", "-1", "16384", "x"} {
		c, err := claim.Take(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	busy := errors.New("device busy")
	removed, unknown, err := reclaim(state, func(i int) error {
		if i == 2 {
			return busy
		}
		return nil
	})
	if !slices.Equal(removed, []int{0, 3}) || !slices.Equal(unknown, []string{filepath.Join(dir, "4")}) || !errors.Is(err, busy) {
		t.Errorf("removed %v, unknown %q, %v", removed, unknown, err)
	}
	removed, _, err = reclaim(state, func(int) error { return nil })
	if !slices.Equal(removed, []int{2}) || err != nil {
		t.Errorf("the second time: removed %v, %v, want the one that failed", removed, err)
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 7 {
		t.Errorf("left %v, %v, want the live index, the one of an older version and the other names", left, err)
	}
}
