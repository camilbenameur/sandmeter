//go:build linux && (amd64 || arm64) && !seccomp_stub

package seccomp

import "golang.org/x/sys/unix"

// action is what a filter returns for a system call.
type action uint32

// The actions the profiles use. A foreign architecture is the only case
// that kills; everything else that is not allowed gets an errno, because a
// command that is told "no" can go on and one that is killed cannot say why
// it stopped.
const (
	actAllow = action(unix.SECCOMP_RET_ALLOW)
	actKill  = action(unix.SECCOMP_RET_KILL_PROCESS)

	// actEPERM answers a call that is refused on purpose.
	actEPERM = action(unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM))
	// actENOSYS answers every call nobody chose to allow, in both profiles:
	// it is their default action. A C library that tries a newer call and
	// reads "not implemented" takes its fallback; reading "not permitted"
	// it gives up, which is how a filter older than the library breaks
	// programs.
	actENOSYS = action(unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS))
	// actEAFNOSUPPORT answers a socket of a family outside the rule: what
	// the kernel itself says of a family it was built without.
	actEAFNOSUPPORT = action(unix.SECCOMP_RET_ERRNO | uint32(unix.EAFNOSUPPORT))
)

// namespaceFlags is every CLONE_NEW* flag. CLONE_NEWTIME (0x80) lies in the
// low byte that clone reads as the exit signal; the kernel accepts no signal
// number that large, so refusing the bit costs nothing.
const namespaceFlags = unix.CLONE_NEWNS | unix.CLONE_NEWUTS | unix.CLONE_NEWIPC |
	unix.CLONE_NEWUSER | unix.CLONE_NEWPID | unix.CLONE_NEWNET |
	unix.CLONE_NEWCGROUP | unix.CLONE_NEWTIME

// noPointer says that a rule looks at no pointer argument.
const noPointer = -1

// argRule decides one system call from its arguments.
//
// Invariant: an argument is compared as its low 32 bits, and its high half
// is ignored. Every argument compared here is a 32-bit quantity for the
// kernel (the ioctl request and the resource of a limit are unsigned int,
// a socket family and a personality are int, and clone reads the low 32
// bits of its flags), and the kernel throws the high half away before it
// looks. A rule that required the high half to be zero would refuse correct
// programs: a C library that keeps an ioctl request in an int passes it
// sign-extended, so every request with bit 31 set, the one that names a
// pseudo-terminal among them, arrives with a high half of all ones. A rule
// that matched only when the high half is zero would be walked around: with
// one bit set up there the rule would not match, and the kernel would still
// run the request it was written to refuse.
//
// The exception is a pointer, which is compared with null on both halves.
type argRule struct {
	// call is the name of the system call.
	call string
	// arg is the index of the 32-bit argument that is compared.
	arg int
	// values is what it is compared with. The argument matches when it
	// equals one of them or, with anyBit, when it has a bit in common with
	// the one value given.
	values []uint32
	anyBit bool
	// pointer is noPointer, or the index of a pointer argument: the rule
	// then matches only when that pointer is not null as well.
	pointer int
	// match is the action when the rule matches, other when it does not.
	match, other action
}

// argRules are the argument rules, the same in both profiles. Their order is
// the order of their blocks in a program: the calls made most often first,
// since a call that has a rule runs the filter every time.
//
// The constants are those of the architecture this was built for. amd64 and
// arm64 share every value used here, which is what lets one list serve both;
// the test of the recorded programs runs on both and fails if they ever
// differ.
var argRules = []argRule{
	// ioctl: TIOCSTI puts bytes into the input queue of a terminal, and the
	// paste subcommand of TIOCLINUX does the same on a console: a command
	// that holds a terminal of its caller could type into it.
	{call: "ioctl", arg: 1, values: []uint32{unix.TIOCSTI, unix.TIOCLINUX}, pointer: noPointer, match: actEPERM, other: actAllow},

	// clone: no new namespace; see the refused namespace calls of the
	// table.
	{call: "clone", arg: 0, values: []uint32{namespaceFlags}, anyBit: true, pointer: noPointer, match: actEPERM, other: actAllow},

	// socket: four families. A network namespace confines the internet
	// families; it is not what stands between a command and the others.
	// AF_VSOCK talks to the hypervisor and to the host, AF_ALG and
	// AF_PACKET open the kernel's crypto interface and the link layer, and
	// the rarer families are kernel code that few people read.
	{call: "socket", arg: 0, values: []uint32{unix.AF_UNIX, unix.AF_INET, unix.AF_INET6, unix.AF_NETLINK}, pointer: noPointer, match: actAllow, other: actEAFNOSUPPORT},

	// socketpair: AF_UNIX, the family that pairs are made of.
	{call: "socketpair", arg: 0, values: []uint32{unix.AF_UNIX}, pointer: noPointer, match: actAllow, other: actEAFNOSUPPORT},

	// prlimit64 and setrlimit: the limit on core files stays where the
	// sandbox put it. A sandbox sets it to 1, the one value at which the
	// kernel does not start the host's core handler for a crash; a command
	// that lowered it to 0 would bring the handler back. Reading the limit
	// (a null new limit) is allowed.
	//
	// The cost: a program that turns core dumps off for itself, as a
	// security measure, treats a refusal as fatal: gpg exits with "can't
	// disable core dumps", and the agents that keep secrets are likely to
	// do the same. Both profiles refuse alike, so compat is no way out. Answering success and
	// leaving the limit at 1 would spare them, and would be a deliberate
	// lie to the program; it is not done.
	{call: "prlimit64", arg: 1, values: []uint32{unix.RLIMIT_CORE}, pointer: 2, match: actEPERM, other: actAllow},
	{call: "setrlimit", arg: 0, values: []uint32{unix.RLIMIT_CORE}, pointer: noPointer, match: actEPERM, other: actAllow},

	// personality: the values upstream allows. 0 and 8 are the 64-bit and
	// the 32-bit Linux personality, 0x20000 makes uname report a 2.6
	// kernel, and 0xffffffff asks for the current value without changing
	// it. The flags that switch off address randomisation or make data
	// executable are not among them.
	{call: "personality", arg: 0, values: []uint32{0, 0x0008, 0x20000, 0x20008, 0xffffffff}, pointer: noPointer, match: actAllow, other: actEPERM},
}
