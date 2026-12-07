//go:build linux

package native

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// checkProgramReachable says whether the init, which starts as user 0 of the
// sandbox (an unprivileged id of the host), can execute the program that is
// running now.
//
// The init is this very binary, started through /proc/self/exe. A binary
// installed 0750 or built under umask 027 cannot be executed by that id, and
// the failure would come late and raw, on the first command, as
// "fork/exec /proc/self/exe: permission denied". Start asks first and names
// the cause and the fix.
//
// It reads the mode, the owner and the group of the file; it does not look at
// the directories above it, which the kernel resolves through /proc/self/exe
// without the caller's rights.
func checkProgramReachable(info fs.FileInfo, idBase uint32) error {
	mode := info.Mode()
	if !mode.IsRegular() {
		return fmt.Errorf("the running program is not a regular file (mode %v)", mode)
	}
	var uid, gid uint32
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		uid, gid = st.Uid, st.Gid
	}
	switch {
	case mode.Perm()&0o001 != 0:
		return nil
	case uid == idBase && mode.Perm()&0o100 != 0:
		return nil
	case gid == idBase && mode.Perm()&0o010 != 0:
		return nil
	}
	return fmt.Errorf("the program that is running (mode %04o) cannot be executed by the unprivileged id %d the init starts under: give the file the execute bit for everybody (chmod o+x) or install it under a umask of 022", mode.Perm(), idBase)
}

// checkSelfExecutable runs checkProgramReachable on /proc/self/exe.
func checkSelfExecutable(idBase uint32) error {
	info, err := os.Stat("/proc/self/exe")
	if err != nil {
		return fmt.Errorf("examine the running program: %w", err)
	}
	return checkProgramReachable(info, idBase)
}
