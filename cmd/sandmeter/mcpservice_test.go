package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/engine"
	"github.com/camilbenameur/sandmeter/receipt"
)

// The report tool reads every receipt that run can return and verify accepts.
func TestReportReadsAReceiptOver16MiB(t *testing.T) {
	// A key directory that others can write to is refused.
	home := t.TempDir()
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SANDMETER_HOME", home)
	key, err := receipt.LoadOrCreateKey(keyPath())
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := receipt.Sign(receipt.Receipt{
		Schema:       receipt.SchemaV1,
		Argv:         []string{strings.Repeat("a", 16<<20)},
		Policy:       []byte("{}"),
		PolicySHA256: receipt.PolicyHashV1([]byte("{}")),
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "big.json"), envelope, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := (&mcpService{e: &engine.Engine{ReceiptDir: dir}}).Report(t.Context(), "big.json")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out, "signature ok") {
		t.Errorf("report: %.80q", out)
	}
}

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
