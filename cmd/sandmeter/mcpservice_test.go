package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/engine"
	"github.com/camilbenameur/sandmeter/internal/mcpserver"
	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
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

// TestMCPServiceRunAndReport holds the adapter between the MCP server and the
// engine to two things: a run hands on how the command ended, and report reads
// receipts of the receipt directory only, even a receipt that verifies.
func TestMCPServiceRunAndReport(t *testing.T) {
	ctx := context.Background()
	standInHome(t, sandbox.Result{ExitCode: 137, Killed: "oom", Stdout: []byte("out\n")})
	e, err := newEngine("")
	if err != nil {
		t.Fatal(err)
	}
	m := &mcpService{e: e}
	s, err := m.Start(ctx, mcpserver.StartRequest{Image: standInImage})
	if err != nil {
		t.Fatal(err)
	}
	r, err := m.Run(ctx, s.ID, []string{"true"})
	if err != nil {
		t.Fatal(err)
	}
	if r.ExitCode != 137 || r.Killed != "oom" || r.Stdout != "out\n" {
		t.Errorf("run says exit %d, killed %q, stdout %q", r.ExitCode, r.Killed, r.Stdout)
	}

	for _, path := range []string{r.ReceiptPath, filepath.Base(r.ReceiptPath)} {
		if got, err := m.Report(ctx, path); err != nil || !strings.HasPrefix(got, "signature ok") {
			t.Errorf("report %s: %q, %v", path, got, err)
		}
	}

	data, err := os.ReadFile(r.ReceiptPath)
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(filepath.Dir(e.ReceiptDir), "outside.json")
	if err := os.WriteFile(outside, data, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{outside, filepath.Join("..", "outside.json")} {
		if got, err := m.Report(ctx, path); err == nil {
			t.Errorf("report %s read a file outside the receipt directory: %q", path, got)
		}
	}
}
