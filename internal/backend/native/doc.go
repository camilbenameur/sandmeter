//go:build linux

// Package native is the backend that runs a command on the namespaces,
// cgroups and seccomp of the host's own kernel.
//
// # Shape
//
// The supervisor runs in the worker, as root, in a mount namespace of its own.
// For each command it creates a leaf of the session's cgroup, mounts the
// layered root file system, and starts this same executable with the hidden
// argument entry.Init in new user, mount, pid, uts, ipc and network
// namespaces, placed in the leaf from its first instruction. That process is
// the first stage of the init and stays process 1 of the sandbox for the life
// of the command. It builds the root file system from a descriptor it was
// handed, applies the kernel settings, masks what must not be seen, gives up
// its privileges and starts the second stage (entry.Exec), which gives up the
// command's privileges, installs the syscall filter and executes the command.
// The command is therefore never process 1: it is a child of the init and
// ends as it would under a shell.
//
// # Control channel
//
// Supervisor and init talk over one stream socket pair (descriptor 3 of the
// init): length-prefixed JSON frames with a size cap, unknown fields refused
// (see control.go). End of file on the channel means the supervisor is gone,
// and the init then kills everything in the sandbox and exits.
//
// # Read-back
//
// Nothing the receipt says about the sandbox is taken from what the code
// meant to do. When the second stage reports that its filter is installed and
// before the command is allowed to run, the supervisor reads the posture of
// both processes from the kernel (/proc/<pid>/status, uid_map, gid_map, the
// cgroup file) and refuses to go on if it differs from what was asked.
//
// # Status
//
// The backend is built and unit-tested here. The parts that need root, user
// namespaces, cgroups and mounts are covered by tests behind the integration
// build tag that have not been run in the environment this code was written
// in: they are built, not yet run.
//
// # Legacy files
//
// Files whose name starts with legacy are the first native backend, kept as
// it was until the engine moves to the backend of the other files. Nothing in
// this package outside them may refer to them.
package native
