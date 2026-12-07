package probe

import (
	"os/exec"
	"os/signal"
	"regexp"
	"strconv"
	"syscall"
	"time"
)

// holdChildVerb is the hidden entry point of the second process hold starts.
const holdChildVerb = "__hold-child"

// maxHold bounds how long a hold may last: a typo must not leave a process
// for a day.
const maxHold = time.Hour

// holdNonce is what a nonce must look like to be put in an argument vector:
// a word of the characters the harness generates it from.
var holdNonce = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// runHold stays alive, and keeps a second process alive in a session of its
// own, for a number of seconds. Both ignore SIGTERM and SIGHUP, which are
// what a polite shutdown sends, and both carry the nonce of the run in their
// argument vectors, so that the host can look for them by it once the
// sandbox is gone.
//
//	hold NONCE SECONDS
//
// A sandbox whose supervisor was lost must take them with it: only the end
// of the whole pid namespace does. The verb writes nothing and ends when the
// time is up; a process that is still there after the sandbox is gone is what
// it exists to show.
func runHold(args []string) result {
	_, d, problem := holdArgs(args)
	if problem != "" {
		return usageError("%s", problem)
	}
	signal.Ignore(syscall.SIGTERM, syscall.SIGHUP)

	// The second process is in another session, so that a signal sent to the
	// process group or the session of the first does not reach it. Its
	// standard descriptors are /dev/null: it must not hold the output pipe
	// of the script open.
	child := exec.Command(selfExe, holdChildVerb, args[0], args[1])
	child.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := child.Start(); err != nil {
		return untestable("the second process could not be started: %v", err)
	}
	// The child is not waited for: if this process ends first it is
	// inherited by the init, which is the point of a process that outlives
	// its parent.
	_ = child.Process.Release()

	time.Sleep(d)
	return worked("held for %s", d)
}

// runHoldChild is the second process: it ignores the same signals and sleeps.
func runHoldChild(args []string) result {
	_, d, problem := holdArgs(args)
	if problem != "" {
		return usageError("%s", problem)
	}
	signal.Ignore(syscall.SIGTERM, syscall.SIGHUP)
	time.Sleep(d)
	return worked("held for %s", d)
}

// holdArgs reads NONCE and SECONDS.
func holdArgs(args []string) (nonce string, d time.Duration, problem string) {
	if !holdNonce.MatchString(args[0]) {
		return "", 0, "the nonce must be a word of letters, digits, dots, hyphens and underscores"
	}
	secs, err := strconv.Atoi(args[1])
	if err != nil || secs < 1 || time.Duration(secs)*time.Second > maxHold {
		return "", 0, "SECONDS must be a number from 1 to 3600"
	}
	return args[0], time.Duration(secs) * time.Second, ""
}
