// Package gvisor runs commands under runsc, gVisor's OCI runtime, behind the
// contract of package sandbox. It is a preview: off unless the operator lists
// it, network "none" only, and every limit and counter says what it covers.
//
// # What it is
//
// A user-space kernel (the Sentry, with a gofer process that serves the
// files) executes the sandboxed program's system calls, so the program never
// meets the host's kernel directly. gVisor is not a virtual machine: the
// Sentry and the gofer are host processes, themselves confined, and a flaw in
// them is a flaw of the host. The package does not share a network device or
// a firewall rule with the native backend: there is no network in this
// backend but loopback, and nothing is added to the host's network namespace.
//
// # What it shares with the native backend
//
// The root filesystem is the same overlay of the same layers, mounted by the
// worker in its own mount namespace for the time of one command and handed to
// runsc as the root of the bundle. The limits are those of the same cgroup
// layout: one group per session that carries them, one leaf per command in
// which runsc is started with CLONE_INTO_CGROUP, so that the Sentry and the
// gofer are in the leaf and the counters are read from it. The syscall
// profile is the same table, handed to runsc as the OCI seccomp object.
//
// # What the numbers cover
//
// The leaf holds runsc, the gofer and the Sentry as well as the command, so
// every counter has the scope "runtime+workload" and is not comparable with
// the native backend's, whose leaf holds the command and a small init. A
// memory limit bounds the Sentry's own use too (its minimum is 128 MiB for
// that reason). The task limit is not offered: the host counts the runtime's
// threads, which are not the sandbox's tasks, so a policy with limits.pids is
// refused before anything runs, and the session group carries no task limit.
// Network flows are not recorded: there is no network to record.
//
// The refusal of nested user namespaces, which every session needs on the
// native backend, is not offered here: the Sentry emulates user namespaces
// inside the sandbox, and only a syscall profile that filters the calls that
// create one would refuse them (the profile off does not). The capabilities
// say so, with that reason, and the check refuses a policy for this backend
// for as long as the control is required and withdrawn.
//
// The syscall profile is installed by runsc from the OCI object, not by this
// package, so no filter digest is reported: a digest of a program that did
// not run would be a claim without a witness.
//
// A program that dies of a signal inside gVisor is not seen by the host as
// signalled: runsc reports the death as an exit status of 128 plus the signal
// number, and that is what the result carries (status "exited"). Only a
// command that the sandbox itself ended (time limit, memory limit, free-space
// floor, cancellation, stop) has the status "killed".
//
// # How a command runs
//
// One command is one "runsc run" in a bundle written for it, with its own
// --root (one per session, never shared), --network=none, --overlay2=none
// (writes go to the overlay, which the diff reads) and --ignore-cgroups
// (runsc leaves alone the cgroup it was started in). The create, start and
// wait sequence is not used: "runsc wait" asks the sandbox process, over its
// control socket, for the status of a container, and a separate process that
// arrives after a short command has already finished finds no sandbox to ask.
// "runsc run" is the invocation that waits for the sandbox directly, and the
// one that has been run on the supported kernels with the configuration below.
//
// The status that "runsc run" ends with is the command's exit status, and
// runsc's own failures end with 128 as well (and a panic with 2), values a
// command may use legitimately (git does 128, for every fatal error). Which
// of the two it is is told by two witnesses that runsc writes itself, each
// read within a bound. The error log (--log) holds one JSON line with the
// level "error" for each failure runsc reports once its configuration is
// read, and an error line makes the result a set-up failure that carries
// those lines. That log stays clean when runsc fails before it has one (a
// flag it does not know, a log file it cannot open), so it is not proof of
// anything; the proof is the line "Exiting with status" that runsc writes to
// its debug log (--debug-log, for the one process whose end is read) on the
// one path that ends with the sandbox's status. A status without that line,
// 128 and 2 and 0 included, is a set-up failure that carries the end of
// runsc's output.
//
// That output is the command's standard error as well, so a set-up failure
// that has no error line of runsc's may carry something the workload wrote,
// and runsc's messages name host paths of the state directory. They are
// bounded and are never more than a record's text allows.
//
// Whether a command can be started at all is decided before runsc runs: the
// program is looked up in the mounted root with openat2(RESOLVE_IN_ROOT), by
// the PATH the command will have, and a missing program (127) or one that is
// not an executable file (126) is a result of its own, with no runsc started.
//
// # Stopping
//
// The time limit, the context of the command, Stop and the free-space floor
// all end a command through one function: "runsc kill --all KILL" (its answer
// is logged and not trusted), then, every half second until the process that
// runs the container has been reaped, cgroup.kill of the leaf and a kill of
// that process. A command can always be ended, whatever runsc says.
//
// The limit of time counts from the moment runsc is started: setting up the
// group, the mount and the bundle is bounded by the context and by Stop, and
// is not the command's.
//
// There is no kill switch for the death of the worker itself: runsc runs in a
// process group of its own, and the loop and the timer live in the worker. If
// the worker is killed, the Sentry, the gofer and the command run on, with
// no time limit, until something else ends the group of the command: this
// package has nothing that does, and the caller's sweep of the groups it
// finds left behind at start is the way they are brought back.
//
// # The user namespace
//
// Under the OCI configuration with a user namespace that maps 0 to the id base
// (65536 ids), the Sentry and the gofer run as the shifted id on the host and
// the files a command writes are owned by it, as with the native backend. runsc
// then opens the bundle and the root filesystem by path as that id, so every
// directory from the session directory up to / must be searchable by it. The
// package checks the chain and never changes a mode. When one directory is not
// searchable (the packaged layout keeps the state directory closed to
// everybody but root) the session runs without the mapping, and that is a
// recorded downgrade, never a refusal to start: the Sentry and the gofer are
// then host root, inside a state directory that only root can enter, in a
// private mount namespace, and a session with a project is refused, because
// the files of the project must be written under the shifted id. The backend
// reads back, after the fact, as which host ids the Sentry and the gofer ran,
// and records those and not the ids it asked for. The configuration of a
// command (its arguments and environment) is written for root alone, and the
// state of runsc with it: the one id that every sandbox runs as does not read
// another sandbox's files.
//
// # Trust in the runtime
//
// runsc is run from an absolute path only, never found through PATH, and only
// when the file and every directory above it belong to root and cannot be
// written by group or others. The directory of runsc's helper programs
// (gvisor-bin, beside the real file, whose programs runsc starts as root) is
// held to the same rule, entry by entry, within a bound, and no link is
// followed. A link as the file itself is refused, as the host probe refuses
// it. Its release is read from "runsc --version" and
// must not be older than the minimum, which the configuration can raise and
// not lower: the first release that has the fixes for
// the vulnerabilities of the Sentry and the gofer that this backend knows of,
// and that honours the error number of the OCI seccomp object, without which
// every refused call would answer EPERM and a program could not tell an absent
// call from a forbidden one.
package gvisor
