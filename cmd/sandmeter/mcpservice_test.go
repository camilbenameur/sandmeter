package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/mcpserver"
	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
)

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
