//go:build linux && (amd64 || arm64) && !seccomp_stub

package seccomp

// The default profile started as the default seccomp profile of the Moby
// project, read for the capabilities of internal/caps: what that profile
// allows without condition, on amd64 or arm64, on the kernels sandmeter runs
// on, or to a process without CAP_SYS_ADMIN. The upstream file is kept
// unmodified under testdata/moby, with its commit and its licence, and only
// the tests read it: one of them fails, by name, on any difference between
// it and the table that is not in the list below.
//
// Three differences are in the shape of the program and not in the list:
//
//   - a call nobody allowed answers ENOSYS here and EPERM upstream;
//   - a call made through another calling convention kills the process
//     here, where upstream filters the 32-bit conventions as well;
//   - an x32 number answers ENOSYS.

// deviationKind says in which direction a call differs from upstream.
type deviationKind uint8

const (
	// notAllowed: upstream allows the call, and the default profile does
	// not: the table refuses it or leaves it unchosen.
	notAllowed deviationKind = iota + 1
	// narrowed: both allow the call, and an argument rule here refuses
	// values that upstream allows.
	narrowed
	// added: the default profile allows a call, or a value of an argument,
	// that upstream does not.
	added
)

// deviation is one declared difference from upstream.
type deviation struct {
	call string
	kind deviationKind
	why  string
}

// deviations is every difference between the default profile and upstream
// for the kept capabilities, one line each. Nothing is added: every call
// and every argument value the default profile allows, upstream allows.
var deviations = []deviation{
	{"adjtimex", notAllowed, "refused, as the deny list before it did: a sandbox has no use for the clock state of the host, and its tuning is for CAP_SYS_TIME, which no sandbox keeps; upstream allows it, so a caller that only reads the state (ntp_gettime) gets EPERM here"},
	{"clock_adjtime", notAllowed, "refused for the same reason: the call for any clock"},
	{"modify_ldt", notAllowed, "unchosen: it writes the descriptor table of an x86 process, which 64-bit programs have no use for"},
	{"name_to_handle_at", notAllowed, "refused: it makes the file handles that open_by_handle_at, refused everywhere, turns into descriptors"},
	{"process_vm_readv", notAllowed, "refused: it reads the memory of another process"},
	{"process_vm_writev", notAllowed, "refused: it writes the memory of another process"},
	{"ptrace", notAllowed, "refused: it controls another process; a debugger does not run under a profile"},

	{"clone", narrowed, "CLONE_NEWTIME is refused with the other namespace flags; upstream's mask lacks it"},
	{"ioctl", narrowed, "TIOCSTI and TIOCLINUX are refused; upstream has no rule on ioctl"},
	{"prlimit64", narrowed, "the limit on core files cannot be set; upstream has no rule on limits"},
	{"setrlimit", narrowed, "the same, by the older call"},
	{"socket", narrowed, "four families: AF_UNIX, AF_INET, AF_INET6 and AF_NETLINK; upstream allows some thirty"},
	{"socketpair", narrowed, "AF_UNIX only; upstream also allows AF_TIPC"},
}
