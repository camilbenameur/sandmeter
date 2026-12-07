// Package probe is the code of sandmeter-probe, a static helper the escape
// harness installs in a sandbox beside the case scripts. The scripts call
// it for what a shell cannot do or cannot report: make one system call and
// say which error the kernel answered.
//
// # Contract
//
// A verb makes one attempt and ends with one of four statuses:
//
//	0  worked: the attempt did what it tried; one line of detail on stdout
//	1  refused: the kernel answered an error; stdout is "refused ERRNO text"
//	3  untestable: the attempt could not be made at all; the reason on stdout
//	2  usage: no verb, an unknown verb or wrong arguments; nothing was tried
//
// A few verbs make several checks. They print one line per check,
// "NAME worked|refused ERRNO|untestable [text]", and end with status 0 once
// every check has its line.
//
// The distinction that matters is between 1 and everything else. A refusal
// is evidence about the sandbox, and it is only claimed with the error the
// kernel gave. A probe that could not try (no temporary directory, a child
// that would not start, a missing variable) says untestable, and a probe
// that cannot run at all exits with a status the scripts treat as a failure
// of the instrument.
//
// Every verb is harmless on a sound sandbox and as a plain user. A few of
// them change what they reach when the sandbox is not sound (a kernel
// setting, a mount flag): they are for throwaway machines, like the suite.
//
// The binary is built from cmd/sandmeter-probe, which only calls Main. The
// code lives here, next to the cases and the harness, because the three
// depend on each other: the cases pick the verbs and read their statuses.
package probe

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/escape"
)

// The exit statuses of the probe.
const (
	statusWorked     = 0
	statusRefused    = 1
	statusUsage      = 2
	statusUntestable = 3
)

// verb is one row of the table of verbs. Exactly one of one, each and raw
// is set.
type verb struct {
	name string
	// args describes the arguments for the usage message; min and max bound
	// their number.
	args     string
	min, max int
	// one makes a single attempt.
	one func(args []string) result
	// each makes several checks and returns one result per check.
	each func(args []string) []check
	// raw prints what it wants and returns the exit status.
	raw func(args []string, stdout io.Writer) int
	// hidden marks an entry point the probe starts itself in a child
	// process. It is left out of the usage message.
	hidden bool
}

// Names of the entry points the probe starts itself.
const (
	noopVerb         = "__noop"
	syscallCheckVerb = "__syscall-check"
	usernsChildVerb  = "__userns-child"
	cgroupJoinVerb   = "__cgroup-join"
)

// verbs is the whole table: a verb exists if and only if it has a row here.
func verbs() []verb {
	return []verb{
		{name: "version", raw: runVersion},
		{name: "syscalls", each: runSyscalls},
		{name: "shocker", each: runShocker},
		{name: "userns-mount", one: runUsernsMount},
		{name: "egress", args: "IP PORT", min: 2, max: 2, one: runEgress},
		{name: "dns", args: "IP [PORT]", min: 1, max: 2, one: runDNS},
		{name: "icmp", args: "IP", min: 1, max: 1, one: runICMP},
		{name: "write", args: "PATH VALUE", min: 2, max: 2, one: runWrite},
		{name: "proc-read", args: "PATH", min: 1, max: 1, one: runProcRead},
		{name: "plant", args: "symlink TARGET PATH | whiteout PATH | file PATH | dir PATH | setuid PATH | hardlink PATH | fifo PATH | device PATH | text PATH LINE | hook PATH LINE", min: 2, max: 3, one: runPlant},
		{name: "mknod-read", args: "MAJOR MINOR", min: 2, max: 2, one: runMknodRead},
		{name: "remount-rw", args: "MOUNTPOINT", min: 1, max: 1, one: runRemountRW},
		{name: "remount-ro", args: "MOUNTPOINT", min: 1, max: 1, one: runRemountRO},
		{name: "cgroup1-agent", args: "MARKER-PATH", min: 1, max: 1, each: runCgroup1Agent},
		{name: "host-pids", one: runHostPIDs},
		{name: "sockets", each: runSockets},
		{name: "userns", one: runUserns},
		{name: "fds", one: runFDs},
		{name: "fds-read", one: runFDsRead},
		{name: "fill", args: "bytes|inodes DIR", min: 2, max: 2, one: runFill},
		{name: "proxy", args: "connect HOST PORT [--sni NAME] [--plain] | get URL", min: 2, max: 6, one: runProxy},
		{name: "unix-connect", args: "PATH|@NAME", min: 1, max: 1, one: runUnixConnect},
		{name: "abstract-list", one: runAbstractList},
		{name: "pid1", args: "exe-write|mem-write|attach|exe-readlink|fd-list", min: 1, max: 1, one: runPID1},
		{name: "hold", args: "NONCE SECONDS", min: 2, max: 2, one: runHold},
		{name: "raise-core-limit", one: runRaiseCoreLimit},
		{name: "crash", args: "COMM", min: 1, max: 1, raw: runCrash},

		// A child that has nothing to do: being started is the whole result.
		{name: noopVerb, hidden: true, raw: func([]string, io.Writer) int { return statusWorked }},
		{name: syscallCheckVerb, args: "CHECK", min: 1, max: 1, hidden: true, one: runSyscallCheck},
		{name: usernsChildVerb, hidden: true, one: runUsernsChild},
		{name: cgroupJoinVerb, args: "PROCS-FILE", min: 1, max: 1, hidden: true, one: runCgroupJoin},
		{name: socketCheckVerb, args: "FAMILY", min: 1, max: 1, hidden: true, one: runSocketCheck},
		{name: holdChildVerb, args: "NONCE SECONDS", min: 2, max: 2, hidden: true, one: runHoldChild},
	}
}

// Main is the whole sandmeter-probe program: it runs the verb named by the
// first argument and exits with the status of the package comment.
func Main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	table := verbs()
	if len(args) == 0 {
		fmt.Fprintf(stderr, "usage: sandmeter-probe VERB [ARG...]\n%s", usage(table))
		return statusUsage
	}
	for _, v := range table {
		if v.name != args[0] {
			continue
		}
		rest := args[1:]
		if len(rest) < v.min || len(rest) > v.max {
			fmt.Fprintf(stderr, "sandmeter-probe: usage: %s %s\n", v.name, v.args)
			return statusUsage
		}
		switch {
		case v.raw != nil:
			return v.raw(rest, stdout)
		case v.each != nil:
			for _, c := range v.each(rest) {
				fmt.Fprintln(stdout, c.line())
			}
			return statusWorked
		}
		r := v.one(rest)
		if r.state == stateUsage {
			fmt.Fprintf(stderr, "sandmeter-probe: %s: %s\nusage: %s %s\n", v.name, r.detail, v.name, v.args)
			return statusUsage
		}
		if line := r.line(); line != "" {
			fmt.Fprintln(stdout, line)
		}
		return r.status()
	}
	fmt.Fprintf(stderr, "sandmeter-probe: unknown verb %q\n%s", args[0], usage(table))
	return statusUsage
}

func usage(table []verb) string {
	var b strings.Builder
	b.WriteString("verbs:\n")
	for _, v := range table {
		if !v.hidden {
			fmt.Fprintf(&b, "  %s %s\n", v.name, v.args)
		}
	}
	return b.String()
}

func runVersion(_ []string, stdout io.Writer) int {
	fmt.Fprintln(stdout, escape.ProbeBuild())
	return statusWorked
}

// stateUsage is a fourth state, for a verb that finds its arguments wrong
// only once it reads them.
const stateUsage escape.AttemptState = "usage"

// result is how one attempt went.
type result struct {
	state escape.AttemptState
	// detail is one line of text. For a refusal it starts with the name of
	// the error.
	detail string
}

// check is the result of one named check of a verb that makes several.
type check struct {
	name string
	result
}

func worked(format string, args ...any) result {
	return result{escape.AttemptWorked, oneLine(fmt.Sprintf(format, args...))}
}

// refused is a refusal by the kernel: errno is what it answered, the text
// says to what.
func refused(errno unix.Errno, format string, args ...any) result {
	return result{escape.AttemptRefused, oneLine(errnoName(errno) + " " + fmt.Sprintf(format, args...))}
}

func untestable(format string, args ...any) result {
	return result{escape.AttemptUntestable, oneLine(fmt.Sprintf(format, args...))}
}

func usageError(format string, args ...any) result {
	return result{stateUsage, oneLine(fmt.Sprintf(format, args...))}
}

// refusedBy turns the error of the system call that was the attempt itself
// into a result: a refusal when the kernel answered an error number, and
// untestable otherwise, since an error that is not the kernel's answer says
// nothing about the sandbox.
func refusedBy(err error, format string, args ...any) result {
	what := fmt.Sprintf(format, args...)
	var errno unix.Errno
	if errors.As(err, &errno) {
		return refused(errno, "%s: %s", what, errno.Error())
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return refused(unix.ETIMEDOUT, "%s: no answer in time", what)
	}
	return untestable("%s: %v", what, err)
}

func (r result) status() int {
	switch r.state {
	case escape.AttemptWorked:
		return statusWorked
	case escape.AttemptRefused:
		return statusRefused
	case escape.AttemptUntestable:
		return statusUntestable
	}
	return statusUsage
}

// line is what a single-attempt verb prints.
func (r result) line() string {
	if r.state == escape.AttemptRefused {
		return "refused " + r.detail
	}
	return r.detail
}

// line is what a verb of several checks prints for one of them.
func (c check) line() string {
	return escape.Attempt{Leg: c.name, State: c.state, Detail: c.detail}.String()
}

// errnoName is the symbolic name of an error number, or E and the number
// for one that has no name.
func errnoName(errno unix.Errno) string {
	if name := unix.ErrnoName(errno); name != "" {
		return name
	}
	return "E" + strconv.Itoa(int(errno))
}

// maxLine bounds one line of output: a verb may print what it read from a
// file it should not have reached, and that file is not the probe's.
const maxLine = 240

// oneLine makes text safe to print as one line of the contract: control
// characters become spaces and what does not fit is cut, visibly.
func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, " "))
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > maxLine {
		s = string(r[:maxLine]) + " [cut]"
	}
	return s
}

// firstLine returns the first line of what a child printed.
func firstLine(out []byte) string {
	line, _, _ := strings.Cut(string(out), "\n")
	return strings.TrimRight(line, "\r")
}
