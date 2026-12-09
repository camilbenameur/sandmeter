//go:build linux

package native

// maxOpenFiles is the number of descriptors the init and the command may
// have, when the host's hard limit allows it: enough for any build tool, and
// small enough that a process which opens files in a loop is stopped by the
// limit and not by the host's. A limit is never raised above what the process
// inherited: lowering is all an unprivileged namespace may do (see
// limitFor).
const maxOpenFiles = 4096
