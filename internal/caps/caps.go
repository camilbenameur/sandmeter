// Package caps is the one table of the Linux capabilities that root keeps
// inside a sandbox.
//
// A command runs as uid 0 of the sandbox's own user namespace. What that
// root may do is bounded by the capabilities left to it, and several places
// have to agree on which those are: the code that drops every other one
// before the command starts, the configuration of a runtime that takes the
// list by name, the receipt that records it, and the syscall profiles, which
// are derived from the upstream container profile for exactly this set.
// This table is where the list is written, once.
//
// The set is the usual default of container runtimes made smaller. Left
// out, beside the capabilities no runtime grants by default:
//
//   - CAP_MKNOD, CAP_NET_RAW and CAP_SETFCAP: device nodes, raw sockets and
//     file capabilities are not something a coding agent's command needs;
//   - CAP_SYS_CHROOT: every syscall profile refuses chroot, and the sandbox
//     has switched roots before the command starts;
//   - CAP_SETPCAP: it would let the command change its bounding set, its
//     inheritable set and its securebits, none of which it has a use for;
//   - CAP_AUDIT_WRITE: it lets a process write to the audit log of the host,
//     and the kernel honours it only in the initial user namespace, which a
//     sandbox never is.
//
// A capability held in a sandbox applies to what the sandbox's user
// namespace owns: on the host, sandbox root is an unprivileged uid.
//
// The package is data and builds on every platform. The code that drops
// capabilities belongs to the backends.
package caps

// Cap is one capability.
type Cap struct {
	// Number is the capability's number in the kernel's interface: 0 for
	// CAP_CHOWN.
	Number uintptr
	// Name is its name in upper case without the CAP_ prefix: "CHOWN".
	Name string
}

// kept is the set root keeps inside a sandbox, in number order. The numbers
// are those of <linux/capability.h>; a test compares them with the constants
// of golang.org/x/sys/unix.
var kept = []Cap{
	{0, "CHOWN"},             // package managers and archive tools give files their owners
	{1, "DAC_OVERRIDE"},      // root reads and writes files whatever their mode, as tools run as root expect
	{3, "FOWNER"},            // chmod and utimes on files of another owner
	{4, "FSETID"},            // a file keeps its set-id bits when root changes it
	{5, "KILL"},              // signal a process of any uid of the sandbox
	{6, "SETGID"},            // change group, for the tools that step down to a service user
	{7, "SETUID"},            // change user, for the same
	{10, "NET_BIND_SERVICE"}, // listen on a port below 1024, as a test server on loopback does
}

// initKept is what the first process of a sandbox keeps while a command
// runs: it has to signal the command whatever uid the command took, and
// needs nothing else.
var initKept = []Cap{
	{5, "KILL"},
}

// Kept returns the capabilities root keeps inside a sandbox, in number
// order: the bounding, permitted and effective sets of a command. The
// inheritable and ambient sets of a command are empty.
func Kept() []Cap {
	return append([]Cap(nil), kept...)
}

// Init returns the capabilities the first process of a sandbox keeps once
// it has set the sandbox up. It is a subset of Kept, so that process holds
// nothing the command does not hold.
func Init() []Cap {
	return append([]Cap(nil), initKept...)
}

// Mask returns Kept as the bit mask the kernel prints in the CapBnd, CapPrm
// and CapEff lines of /proc/<pid>/status: bit n is set for capability n.
func Mask() uint64 {
	var mask uint64
	for _, c := range kept {
		mask |= 1 << c.Number
	}
	return mask
}

// InitMask returns Init as a bit mask, in the form of Mask: the value the
// kernel prints in the capability lines of the status file of the first
// process of a sandbox once it has given up what it does not keep.
func InitMask() uint64 {
	var mask uint64
	for _, c := range initKept {
		mask |= 1 << c.Number
	}
	return mask
}

// OCINames returns the names of Kept as an OCI runtime configuration
// writes them: "CAP_CHOWN".
func OCINames() []string {
	names := make([]string, len(kept))
	for i, c := range kept {
		names[i] = "CAP_" + c.Name
	}
	return names
}

// ShortNames returns the names of Kept without the prefix: "CHOWN".
func ShortNames() []string {
	names := make([]string, len(kept))
	for i, c := range kept {
		names[i] = c.Name
	}
	return names
}
