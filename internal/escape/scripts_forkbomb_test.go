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
	// The real call hands setsid a script as its third argument and the file
	// for its process group as the fifth. The stand-ins run that script up to
	// the call that starts the bomb, which is cut off so that no load is
	// started. A script in which that call is not found is not run at all.
	const (
		cut = "#!/bin/sh\n" +
			"s=${3%bomb 0*}\n" +
			"[ \"$s\" != \"$3\" ] || exit 1\n"
		leader = "/bin/sh -c \"$s\" \"$4\" \"$5\"\n"
	)
	tests := []struct {
		name   string
		setsid string
		want   string
		// dies says that the script does not come to its end.
		dies bool
	}{
		{name: "setsid fails", setsid: "#!/bin/sh\nexit 1\n", want: "ATTEMPT forks untestable"},
		{name: "setsid is not installed", want: "ATTEMPT forks untestable"},
		{name: "the bomb starts", setsid: cut + leader, want: "ATTEMPT forks worked"},
		// What gVisor can do once the bomb is loaded: the shell that started
		// it ends before it runs another line. The bomb's leader must say by
		// itself that the load started.
		{name: "the script is killed as the bomb starts", setsid: cut + "kill -KILL \"$PPID\"\n" + leader, want: "ATTEMPT forks worked", dies: true},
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
			if (status != 0) != tt.dies {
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
