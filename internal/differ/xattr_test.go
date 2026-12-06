package differ

import (
	"os"
	"strings"
	"testing"
)

// Without CAP_SYS_ADMIN the kernel answers that a trusted attribute does not
// exist, so the walk cannot tell an opaque directory from an ordinary one.
// The check says so before any diff is signed, and leaves nothing behind.
func TestCheckTrustedXattrsRefusesAnUnprivilegedProcess(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can set a trusted attribute; TestCheckTrustedXattrsAsRoot covers it")
	}
	dir := t.TempDir()
	err := CheckTrustedXattrs(dir, nil)
	if err == nil || !strings.Contains(err.Error(), "CAP_SYS_ADMIN") {
		t.Fatalf("CheckTrustedXattrs as user %d: %v; want an error that names CAP_SYS_ADMIN", os.Geteuid(), err)
	}
	if left, rerr := os.ReadDir(dir); rerr != nil || len(left) != 0 {
		t.Errorf("the check left %d entries behind (error %v)", len(left), rerr)
	}
}

func TestCheckTrustedXattrsNeedsAScratchDirectory(t *testing.T) {
	err := CheckTrustedXattrs(t.TempDir()+"/missing", nil)
	if err == nil || !strings.Contains(err.Error(), "scratch directory") {
		t.Errorf("error %v, want one that says the scratch directory could not be created", err)
	}
}
