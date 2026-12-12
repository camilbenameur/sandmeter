//go:build integration

package state

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/fsx"
	"github.com/camilbenameur/sandmeter/internal/testhost"
)

// TestRootRemoveRefusesAFilesystemMountedInsideTheSession: a mount point
// inside the tree of a session is not entered, nothing under it is removed,
// and the error says that it is another filesystem. The kernel refuses to
// remove a mount point with EBUSY before the removal looks inside, which
// the unit tests, without a mount, cannot show. Once the mount is gone the
// same Remove succeeds.
func TestRootRemoveRefusesAFilesystemMountedInsideTheSession(t *testing.T) {
	testhost.Require(t, testhost.Root)
	stateDir := filepath.Join(t.TempDir(), "state")
	testhost.AssertClean(t, testhost.Scope{StateRoots: []string{stateDir}})
	removeStateRoot(t, stateDir)
	r, err := Open(stateDir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	s, err := r.Create(CreateOptions{Owner: 1000})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })

	mnt := filepath.Join(s.Dir(), "rw", "upper", "mnt")
	if err := os.MkdirAll(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount("tmpfs", mnt, "tmpfs", unix.MS_NODEV|unix.MS_NOSUID, "size=1m"); err != nil {
		t.Fatalf("mount a tmpfs inside the session: %v", err)
	}
	mounted := true
	unmount := func() {
		if mounted {
			if err := unix.Unmount(mnt, 0); err != nil {
				t.Errorf("unmount the tmpfs of the test: %v", err)
			}
			mounted = false
		}
	}
	// Registered last, so that it runs first, before the clean-up of the
	// state directory and the comparison of the host.
	t.Cleanup(unmount)
	precious := filepath.Join(mnt, "precious")
	if err := os.WriteFile(precious, []byte("survives"), 0o644); err != nil {
		t.Fatal(err)
	}

	err = s.Remove(context.Background())
	if !errors.Is(err, fsx.ErrOtherFilesystem) {
		t.Fatalf("Remove with a filesystem mounted inside: %v, want an error that wraps fsx.ErrOtherFilesystem", err)
	}
	if b, err := os.ReadFile(precious); err != nil || string(b) != "survives" {
		t.Errorf("what the mounted filesystem holds: %q, %v; it must not be removed", b, err)
	}
	// The session is still its owner's, and not marked as released.
	if exists(filepath.Join(s.Dir(), stampFile)) {
		t.Error("a removal that failed left the session marked as released")
	}

	unmount()
	if err := s.Remove(context.Background()); err != nil {
		t.Fatalf("Remove once the mount is gone: %v", err)
	}
	if exists(s.Dir()) {
		t.Error("the session directory is still there")
	}
}

// TestRootTraverseGroupCanSearchTheSessionButNotListIt: with TraverseGID the
// session directory is 0710 and belongs to that group, so a process of the
// group that knows a name inside reaches it and cannot see what else there
// is; a process of no such group reaches nothing. The registry's own files
// stay the owner's alone.
func TestRootTraverseGroupCanSearchTheSessionButNotListIt(t *testing.T) {
	testhost.Require(t, testhost.Root)
	// The directories above the session are opened to everybody for this
	// test, which owns them: the registry itself keeps its own closed.
	top, err := os.MkdirTemp("", "sandmeter-state-traverse-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(top) })
	if err := os.Chmod(top, 0o755); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(top, "state")
	testhost.AssertClean(t, testhost.Scope{StateRoots: []string{stateDir}})
	removeStateRoot(t, stateDir)
	r, err := Open(stateDir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	if err := os.Chmod(stateDir, 0o711); err != nil {
		t.Fatal(err)
	}
	gid := uint32(shifted)
	s, err := r.Create(CreateOptions{Owner: 1000, TraverseGID: &gid})
	if err != nil {
		t.Fatal(err)
	}
	// The session is removed, not only closed: a closed session stays in
	// the state directory for a sweep to remove, and the comparison of the
	// host that ends the test would find it.
	t.Cleanup(func() {
		if err := s.Remove(context.Background()); err != nil {
			t.Errorf("remove the session of the test: %v", err)
		}
		s.Close()
	})

	var st unix.Stat_t
	if err := unix.Lstat(s.Dir(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Mode&0o7777 != 0o710 || st.Gid != gid || st.Uid != 0 {
		t.Fatalf("the session directory has mode %04o, owner %d:%d; want 0710 and root:%d", st.Mode&0o7777, st.Uid, st.Gid, gid)
	}
	asGroup := func(uid, gid uint32, script string) error {
		cmd := exec.Command("/bin/sh", "-c", script, "sh", s.Dir())
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, NoSetGroups: true}}
		out, err := cmd.CombinedOutput()
		if err != nil {
			return errors.New(err.Error() + ": " + string(out))
		}
		return nil
	}
	// A process of the group reaches a name it knows, and cannot list.
	if err := asGroup(shifted+1, gid, `test -e "$1/owner" && ! ls "$1" >/dev/null 2>&1`); err != nil {
		t.Errorf("a process of the group, as a sandbox's uid: %v", err)
	}
	// One of another group reaches nothing.
	if err := asGroup(shifted+1, gid+1, `! test -e "$1/owner"`); err != nil {
		t.Errorf("a process of another group: %v", err)
	}
	// The owner file itself is not readable by the group.
	if err := asGroup(shifted+1, gid, `! cat "$1/owner" >/dev/null 2>&1`); err != nil {
		t.Errorf("the owner record read by the group: %v", err)
	}
}
