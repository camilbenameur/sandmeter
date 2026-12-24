//go:build linux

package vnet

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
