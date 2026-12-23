package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
	"github.com/camilbenameur/sandmeter/receipt"
)

// TestRunExitsWithTheStatusOfTheCommand: a script or an agent reads the status
// of "sandmeter run" as the status of what it ran, and the receipt signs it.
func TestRunExitsWithTheStatusOfTheCommand(t *testing.T) {
	for _, status := range []int{0, 7} {
		standInHome(t, sandbox.Result{ExitCode: status})
		out := filepath.Join(t.TempDir(), "receipt.json")
		code, _, stderr := runCLI("run", "-q", "-image", standInImage, "-receipt", out, "--", "false")
		if code != status {
			t.Fatalf("exit %d, want %d; stderr:\n%s", code, status, stderr)
		}
		pub, err := receipt.LoadPublicKey(keyPath() + ".pub")
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		rec, err := receipt.Verify(data, pub)
		if err != nil {
			t.Fatal(err)
		}
		if rec.ExitCode != status {
			t.Errorf("the receipt says exit %d, want %d", rec.ExitCode, status)
		}
	}
}
