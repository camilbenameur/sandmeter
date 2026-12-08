//go:build linux

package native

import (
	"errors"
	"fmt"
	"syscall"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// The init's exit statuses. The init ends with the status of the command, as
// a shell would report it, so that the supervisor can check what the init said
// on the control channel against what the kernel says the init did.
const (
	// exitInitFailed is the status of an init that could not set the sandbox
	// up or lost its own footing.
	exitInitFailed = 125
)

// facts is everything the supervisor learned about one run once the init is
// reaped. The judgement of how the command ended is a pure function of it, so
// that every way a run can end is a row of a table.
type facts struct {
	// Started says that the order to run was given: the command's program
	// may have executed.
	Started bool
	// InitStatus is how the kernel says the init ended.
	InitStatus syscall.WaitStatus
	// InitReaped says that InitStatus is real: the init was waited for.
	InitReaped bool

	// What the init said, each nil when it said nothing.
	Fail      *failInfo
	ExecError *execErrorInfo
	Child     *childInfo

	// Cause is the first reason the supervisor recorded for ending the run,
	// before the init reported the command's end: a limit, the caller's
	// context, a call of Stop, the floor. Empty when there was none.
	Cause sandbox.KillReason
	// OOM says that the leaf's counters show a kill for the memory limit.
	OOM bool
}

// outcome is the judgement.
type outcome struct {
	Status     sandbox.Status
	ExitCode   int
	Signal     int
	KillReason sandbox.KillReason
	Error      string
}

// initExitCode returns the status a shell would report for the way the init
// ended.
func initExitCode(ws syscall.WaitStatus) int {
	if ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return ws.ExitStatus()
}

// execStatus returns the exit status of a command that could not be started:
// 127 when the program or the directory is not there, 126 for everything else.
func execStatus(errno int) int {
	if syscall.Errno(errno) == syscall.ENOENT {
		return sandbox.ExitNotFound
	}
	return sandbox.ExitNotExecutable
}

// judge decides how a command ended. The rules, in order:
//
//   - A failure of the sandbox is a set-up failure when the order to run was
//     never given; after it the command may have run, and the result is a
//     kill, with the reason recorded or init-lost, whose error says so.
//   - A command that could not be started is exec-failed with 126 or 127,
//     when the init ended with that same status; otherwise the init is lost.
//   - When the init reported the end of the command, the report must agree
//     with the kernel's account of the init's own end, or the init is lost.
//     The memory limit comes first: a kill by the kernel for it is OOM,
//     whatever the supervisor was doing. Otherwise a cause the supervisor
//     recorded before the report is the reason the command was killed, and
//     with none the command ended by itself.
//   - An init that ended without a word is a set-up failure when the order
//     to run was never given, and otherwise a command killed for the cause
//     recorded, or init-lost when there is none.
//
// A cause that the supervisor recorded after the report is never in Cause:
// the run loop stops recording once the report is in.
func judge(f facts) outcome {
	if f.Fail != nil {
		text := fmt.Sprintf("%s: %s", f.Fail.Stage, f.Fail.Text)
		if f.Started {
			// The order to run was given: the command may have run, and
			// "setup-failed" says that no process of it ever did. A caller
			// that retried on that word would run it a second time.
			reason := sandbox.KillInitLost
			if f.Cause != "" {
				reason = f.Cause
			}
			return outcome{Status: sandbox.StatusKilled, KillReason: reason, Error: "the sandbox failed after the command was started (started=true), so the command may have run: " + text}
		}
		return outcome{Status: sandbox.StatusSetupFailed, Error: text}
	}
	if f.ExecError != nil {
		code := execStatus(f.ExecError.Errno)
		if f.InitReaped && initExitCode(f.InitStatus) != code {
			return initLost(f, fmt.Sprintf("the command could not be started (exit %d) and the init then ended with status %d", code, initExitCode(f.InitStatus)))
		}
		return outcome{Status: sandbox.StatusExecFailed, ExitCode: code, Error: f.ExecError.Text}
	}
	if f.Child != nil {
		if !f.InitReaped {
			return initLost(f, "the init reported the end of the command and was not waited for")
		}
		var code int
		switch f.Child.Kind {
		case "exited":
			code = f.Child.Value
		default:
			code = 128 + f.Child.Value
		}
		if got := initExitCode(f.InitStatus); got != code {
			return initLost(f, fmt.Sprintf("the init reported the command's end as status %d and ended with status %d", code, got))
		}
		signal := 0
		if f.Child.Kind == "signalled" {
			signal = f.Child.Value
		}
		switch {
		case f.OOM:
			return outcome{Status: sandbox.StatusKilled, KillReason: sandbox.KillOOM, Signal: signal}
		case f.Cause != "":
			return outcome{Status: sandbox.StatusKilled, KillReason: f.Cause, Signal: signal}
		case f.Child.Kind == "signalled":
			return outcome{Status: sandbox.StatusSignalled, Signal: signal}
		}
		return outcome{Status: sandbox.StatusExited, ExitCode: code}
	}
	return initLost(f, "")
}

// initLost is the judgement of an init that ended without telling how the
// command did.
func initLost(f facts, detail string) outcome {
	how := "the init ended without reporting how the command ended"
	if f.InitReaped {
		switch {
		case f.InitStatus.Signaled():
			how += fmt.Sprintf(" (it was killed by signal %d)", int(f.InitStatus.Signal()))
		default:
			how += fmt.Sprintf(" (it exited with status %d)", f.InitStatus.ExitStatus())
		}
	}
	if detail != "" {
		how = detail
	}
	switch {
	case !f.Started:
		reason := how
		if f.Cause != "" {
			reason = fmt.Sprintf("the run was ended (%s) before the command started: %s", f.Cause, how)
		}
		return outcome{Status: sandbox.StatusSetupFailed, Error: reason}
	case f.OOM:
		return outcome{Status: sandbox.StatusKilled, KillReason: sandbox.KillOOM}
	case f.Cause != "":
		return outcome{Status: sandbox.StatusKilled, KillReason: f.Cause}
	}
	return outcome{Status: sandbox.StatusKilled, KillReason: sandbox.KillInitLost, Error: how}
}

// causes records why the supervisor ended a run. The first cause recorded
// wins, and nothing is recorded once the init has reported the end of the
// command: a timer that fires then lost the race, and the command ended by
// itself.
type causes struct {
	reason   sandbox.KillReason
	finished bool
}

// record notes a reason and reports whether it is the one that counts.
func (c *causes) record(r sandbox.KillReason) bool {
	if c.finished || c.reason != "" {
		return false
	}
	c.reason = r
	return true
}

// finish is called when the init reports the end of the command.
func (c *causes) finish() { c.finished = true }

// errnoOf returns the errno inside err, or EIO.
func errnoOf(err error) int {
	var e syscall.Errno
	if errors.As(err, &e) {
		return int(e)
	}
	return int(syscall.EIO)
}
