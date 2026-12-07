//go:build linux

package native

import (
	"io/fs"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/sandbox/sandboxtest"
)

// fileInfo is a fs.FileInfo with the owner of a file.
type fileInfo struct {
	mode     fs.FileMode
	uid, gid uint32
}

func (f fileInfo) Name() string       { return "program" }
func (f fileInfo) Size() int64        { return 0 }
func (f fileInfo) Mode() fs.FileMode  { return f.mode }
func (f fileInfo) ModTime() time.Time { return time.Time{} }
func (f fileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fileInfo) Sys() any           { return &syscall.Stat_t{Uid: f.uid, Gid: f.gid} }

func TestCheckProgramReachable(t *testing.T) {
	const base = 100000
	for _, tc := range []struct {
		name    string
		info    fileInfo
		mention string // empty when the program is reachable
	}{
		{"world executable", fileInfo{mode: 0o755}, ""},
		{"only the owner and the group", fileInfo{mode: 0o750}, "chmod o+x"},
		{"private", fileInfo{mode: 0o700}, "chmod o+x"},
		{"owned by the id of the init", fileInfo{mode: 0o700, uid: base, gid: base}, ""},
		{"group of the init", fileInfo{mode: 0o750, gid: base}, ""},
		{"owner bit of another owner", fileInfo{mode: 0o700, uid: 1000}, "chmod o+x"},
		{"a directory", fileInfo{mode: fs.ModeDir | 0o755}, "not a regular file"},
	} {
		err := checkProgramReachable(tc.info, base)
		switch {
		case tc.mention == "" && err != nil:
			t.Errorf("%s: %v", tc.name, err)
		case tc.mention != "" && (err == nil || !strings.Contains(err.Error(), tc.mention)):
			t.Errorf("%s: %v, want an error that mentions %q", tc.name, err, tc.mention)
		}
	}
}

func TestTheRunningTestProgramIsReachable(t *testing.T) {
	// The test binary is built by the go tool, which makes it 0755; if a
	// host builds it otherwise, the rest of the backend could not start
	// its init either.
	if err := checkSelfExecutable(sandboxtest.NewSpec(t).IDBase); err != nil {
		t.Skipf("this test binary is not world-executable: %v", err)
	}
}

func TestHostnameOfTheSandbox(t *testing.T) {
	s := sandboxtest.NewSpec(t)
	if got := hostnameOf(s); got != "sandbox" {
		t.Errorf("default host name %q", got)
	}
	s.Hostname = "build-7"
	if got := hostnameOf(s); got != "build-7" {
		t.Errorf("host name %q", got)
	}
}
