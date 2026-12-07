//go:build linux

package native

// maxOpenFiles is the number of descriptors the init and the command may
// have, when the host's hard limit allows it: enough for any build tool, and
// small enough that a process which opens files in a loop is stopped by the
// limit and not by the host's.
const maxOpenFiles = 4096

// nofileLimit returns the soft and hard limit of open files for the sandbox:
// 4096, or the hard limit the supervisor was started with when that is lower.
// A limit is never raised above what the process inherited: lowering is all
// an unprivileged namespace may do, and raising would take a capability the
// sandbox does not have.
func nofileLimit(inheritedHard uint64) uint64 {
	return min(maxOpenFiles, inheritedHard)
}
