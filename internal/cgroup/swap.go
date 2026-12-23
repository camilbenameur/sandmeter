package cgroup

import "path/filepath"

// SwapCaveat says what a memory limit does not cover on this host, or returns
// "". root is the mount point of cgroup v2. Without swap accounting no group
// has a memory.swap.max, so memory.max does not bound what is pushed to swap.
func SwapCaveat(root string) string {
	limited, _ := filepath.Glob(filepath.Join(root, "*", "memory.max"))
	swap, _ := filepath.Glob(filepath.Join(root, "*", "memory.swap.max"))
	if len(limited) > 0 && len(swap) == 0 {
		return "memory.swap.max not available: swap accounting is off, swap use is not limited"
	}
	return ""
}
