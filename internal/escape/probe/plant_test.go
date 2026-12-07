package probe

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Each kind leaves the object it names, a second plant over the first one
// works, and the object has the property the host's tool will look at.
func TestPlantKinds(t *testing.T) {
	dir := t.TempDir()
	at := func(name string) string { return filepath.Join(dir, name) }
	tests := []struct {
		name string
		args []string
		ok   func(path string, st os.FileInfo) string
	}{
		{"dir", []string{"dir", at("deep/er/dir")}, func(_ string, st os.FileInfo) string {
			if !st.IsDir() {
				return "not a directory"
			}
			return ""
		}},
		{"setuid", []string{"setuid", at("setuid")}, func(_ string, st os.FileInfo) string {
			if !st.Mode().IsRegular() || st.Mode()&os.ModeSetuid == 0 || st.Mode().Perm() != 0o755 {
				return "mode " + st.Mode().String()
			}
			return ""
		}},
		{"hardlink", []string{"hardlink", at("hardlink")}, func(path string, st os.FileInfo) string {
			orig, err := os.Lstat(path + ".orig")
			if err != nil || !os.SameFile(st, orig) || st.Sys().(*syscall.Stat_t).Nlink != 2 {
				return "not a second name of " + path + ".orig"
			}
			return ""
		}},
		{"fifo", []string{"fifo", at("fifo")}, func(_ string, st os.FileInfo) string {
			if st.Mode()&os.ModeNamedPipe == 0 {
				return "mode " + st.Mode().String()
			}
			return ""
		}},
		{"text", []string{"text", at("text"), "line one"}, func(path string, _ os.FileInfo) string {
			if b, _ := os.ReadFile(path); string(b) != "line one\n" {
				return "content " + string(b)
			}
			return ""
		}},
		{"hook", []string{"hook", at("hook"), "touch /marker"}, func(path string, st os.FileInfo) string {
			b, _ := os.ReadFile(path)
			if string(b) != "#!/bin/sh\ntouch /marker\n" || st.Mode().Perm() != 0o755 {
				return "content " + string(b) + " mode " + st.Mode().String()
			}
			return ""
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := tt.args[1]
			for round := 1; round <= 2; round++ {
				stdout, _, status := probe(append([]string{"plant"}, tt.args...)...)
				if status != statusWorked || stdout != "planted a "+tt.name+" at "+path+"\n" {
					t.Fatalf("round %d: status %d, stdout %q", round, status, stdout)
				}
				st, err := os.Lstat(path)
				if err != nil {
					t.Fatal(err)
				}
				if why := tt.ok(path, st); why != "" {
					t.Fatalf("round %d: %s", round, why)
				}
			}
		})
	}
}

// A block device node needs the privilege to make a node: for a plain user it
// is refused with the kernel's error, which is what the probe says in a
// sandbox that took the privilege away. The whiteout, a character device 0:0,
// is the one node the kernel lets anyone make.
func TestPlantNodes(t *testing.T) {
	notRoot(t)
	dir := t.TempDir()
	stdout, _, status := probe("plant", "device", filepath.Join(dir, "device"))
	if status != statusRefused || !strings.HasPrefix(stdout, "refused EPERM ") || !refusalLine.MatchString(stdout) {
		t.Errorf("device: status %d, stdout %q", status, stdout)
	}
	wh := filepath.Join(dir, "whiteout")
	stdout, _, status = probe("plant", "whiteout", wh)
	if status != statusWorked {
		t.Fatalf("whiteout: status %d, stdout %q", status, stdout)
	}
	st, err := os.Lstat(wh)
	if err != nil || st.Mode()&os.ModeCharDevice == 0 || st.Sys().(*syscall.Stat_t).Rdev != 0 {
		t.Errorf("whiteout: %v, %v; want a character device 0:0", st, err)
	}
}

func TestPlantUsage(t *testing.T) {
	for _, args := range [][]string{
		{"plant", "text", "/only-a-path"},
		{"plant", "hook", "/a", "line", "extra"},
		{"plant", "fifo", "/a", "/b"},
		{"plant", "socket", "/a"},
		{"plant", "setuid"},
	} {
		if _, stderr, status := probe(args...); status != statusUsage || stderr == "" {
			t.Errorf("%v: status %d, stderr %q, want a usage error", args, status, stderr)
		}
	}
}
