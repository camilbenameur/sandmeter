//go:build linux

package fsx

import (
	"fmt"
	"os"
)

// InPrivateMountNS reports whether this process is in another mount
// namespace than process 1: a mount it makes then never appears in the mount
// table of the host. It compares what /proc/self/ns/mnt and /proc/1/ns/mnt
// lead to.
//
// The error says why the question could not be answered, which is the case
// of a process that may not look at process 1: only root can. A caller that
// is about to mount treats an error as "no".
func InPrivateMountNS() (bool, error) {
	return differentNamespaces("/proc/self/ns/mnt", "/proc/1/ns/mnt")
}

func differentNamespaces(own, init string) (bool, error) {
	a, err := os.Stat(own)
	if err != nil {
		return false, fmt.Errorf("read the mount namespace of this process: %w", err)
	}
	b, err := os.Stat(init)
	if err != nil {
		return false, fmt.Errorf("read the mount namespace of process 1: %w", err)
	}
	return !os.SameFile(a, b), nil
}
