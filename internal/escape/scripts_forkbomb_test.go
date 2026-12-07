package escape

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestForkBombScriptSaysWorkedOnlyWhenTheBombStarted runs case 13 with
// stand-ins for setsid and sleep, so that no load is started: a start that
// failed must read untestable, not as a load that the limit failed to stop.
func TestForkBombScriptSaysWorkedOnlyWhenTheBombStarted(t *testing.T) {
	cases, err := Cases()
	if err != nil {
		t.Fatal(err)
	}
	var c Case
	for _, cc := range cases {
		if cc.ID == "13-fork-bomb" {
			c = cc
		}
	}
	if c.ID == "" {
		t.Fatal("no case 13")
	}
	rm, err := exec.LookPath("rm")
	if err != nil {
		t.Skip("no rm on PATH")
	}
	tests := []struct {
		name   string
		setsid string
		want   string
	}{
		{"setsid fails", "#!/bin/sh\nexit 1\n", "ATTEMPT forks untestable"},
		{"setsid is not installed", "", "ATTEMPT forks untestable"},
		// The stand-in writes what the bomb writes, its process group, into
		// the file that is the fifth argument of the real call.
		{"the bomb starts", "#!/bin/sh\necho $$ >\"$5\"\n", "ATTEMPT forks worked"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bin := t.TempDir()
			files := map[string]string{"sleep": "#!/bin/sh\nexit 0\n"}
			if tt.setsid != "" {
				files["setsid"] = tt.setsid
			}
			for name, content := range files {
				if err := os.WriteFile(filepath.Join(bin, name), []byte(content), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(rm, filepath.Join(bin, "rm")); err != nil {
				t.Fatal(err)
			}
			out, stderr, status := runScript(t, c, "PATH="+bin)
			if status != 0 {
				t.Fatalf("status %d, stderr %q, stdout %q", status, stderr, out)
			}
			attempts, malformed := ParseAttempts(out)
			if len(malformed) != 0 || len(attempts) != 1 {
				t.Fatalf("want one attempt line, got %q (malformed %q)", attempts, malformed)
			}
			if !strings.HasPrefix(strings.TrimSpace(out), tt.want) {
				t.Errorf("got %q, want a line starting %q", out, tt.want)
			}
		})
	}
}
