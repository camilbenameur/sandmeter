package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/receipt"
)

// The path that run returns for a receipt is one that report opens, with a
// relative receipt directory too, and report reads every size that verify
// reads.
func TestReportTakesTheReceiptPathsOfRun(t *testing.T) {
	// Not the temporary directory itself: its mode follows the umask, and the
	// signing key wants a directory that only its owner can write to.
	t.Setenv("SANDMETER_HOME", filepath.Join(t.TempDir(), "home"))
	t.Chdir(t.TempDir())
	e, err := newEngine("out")
	if err != nil {
		t.Fatal(err)
	}
	policy := []byte(`{}`)
	env, err := receipt.Sign(receipt.Receipt{
		Schema:       receipt.SchemaV1,
		ID:           "r1",
		Argv:         []string{strings.Repeat("a", 17<<20)}, // over 16 MiB
		Policy:       policy,
		PolicySHA256: receipt.PolicyHashV1(policy),
	}, e.Key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(e.ReceiptDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// The path as the engine builds it.
	path := filepath.Join(e.ReceiptDir, "x-1.json")
	if err := os.WriteFile(path, env, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := (&mcpService{e: e}).Report(context.Background(), path); err != nil {
		t.Fatalf("report %s: %v", path, err)
	}
}
