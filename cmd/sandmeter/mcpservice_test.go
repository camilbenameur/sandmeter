package main

import (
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
