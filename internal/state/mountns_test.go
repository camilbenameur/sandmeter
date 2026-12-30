//go:build linux

package state

import (
	"os"
	"testing"
)

// TestMountNamespaceAsAnOrdinaryUser: without root there is nothing to
// enter, and "is it private" is answered no rather than guessed.
func TestMountNamespaceAsAnOrdinaryUser(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root this would start the test binary again in a new mount namespace")
	}
	if err := EnterPrivateMountNS(); err != nil {
		t.Errorf("EnterPrivateMountNS as an ordinary user: %v", err)
	}
	if _, err := os.Stat("/proc/1/ns/mnt"); err != nil && InPrivateMountNS() {
		t.Error("InPrivateMountNS answered yes although the namespace of process 1 cannot be read")
	}
}
