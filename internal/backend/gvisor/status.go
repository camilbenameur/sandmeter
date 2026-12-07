//go:build linux

package gvisor

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/camilbenameur/sandmeter/internal/cgroup"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// runscFailure is the exit status runsc ends with when it fails itself. A
// command may end with it too, so it never decides by itself: only the log
// that runsc writes for its failures does.
const runscFailure = 128

// waitOutcome is how the process "runsc run" ended.
type waitOutcome struct {
	// Exit is the exit status when the process exited.
	Exit int
	// Signaled and Signal say that a signal ended the process.
	Signaled bool
	Signal   int
	// Err is a failure to wait for the process that is not its ending.
	Err error
}

// outcomeOf reads the result of cmd.Wait.
func outcomeOf(waitErr error, ps *os.ProcessState) waitOutcome {
	var ee *exec.ExitError
	switch {
	case waitErr == nil:
		return waitOutcome{}
	case errors.As(waitErr, &ee):
		ps = ee.ProcessState
	case ps == nil:
		return waitOutcome{Err: waitErr}
	}
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return waitOutcome{Signaled: true, Signal: int(ws.Signal())}
	}
	if ps.Exited() {
		return waitOutcome{Exit: ps.ExitCode()}
	}
	return waitOutcome{Err: waitErr}
}

// endFacts is everything the status of a command is decided from.
type endFacts struct {
	// Cause is the first reason the sandbox ended the command, "" when it
	// did not.
	Cause sandbox.KillReason
	Wait  waitOutcome
	// Log holds the messages of the error lines runsc wrote in its log.
	Log []string
	// OOMKills is the count of the leaf's memory.events, nil when unknown.
	OOMKills *int64
}

// verdict is the part of a Result that facts decide.
type verdict struct {
	Status   sandbox.Status
	ExitCode int
	Signal   int
	Reason   sandbox.KillReason
	Error    string
}

// classify is the table that turns what was seen into a status.
//
//  1. The sandbox ended the command: killed, with the first cause that fired.
//  2. The kernel ended the group for the memory limit (its count of kills is
//     above zero) and the run did not end by itself with a status of a
//     program: killed, "oom". This comes before runsc's own log, since the
//     Sentry's death under the limit is also reported there.
//  3. runsc wrote an error line: a set-up failure that carries the lines. The
//     exit status of such a run is never the command's.
//  4. A failure to wait: a set-up failure.
//  5. A signal that nobody here sent ended runsc: killed, "supervisor-lost".
//  6. The status 128 without an error line: runsc fails with it and a command
//     may exit with it. It is not signed as either: a set-up failure that
//     says so.
//  7. Otherwise the command exited with the status.
//
// A program that dies of a signal inside gVisor ends with 128 plus the signal
// number and is exited with that code: the host does not see it die.
func classify(f endFacts) verdict {
	switch {
	case f.Cause != "":
		return verdict{Status: sandbox.StatusKilled, Reason: f.Cause, Signal: int(syscall.SIGKILL)}
	case f.OOMKills != nil && *f.OOMKills > 0 && (f.Wait.Signaled || len(f.Log) > 0 || f.Wait.Exit >= runscFailure):
		v := verdict{Status: sandbox.StatusKilled, Reason: sandbox.KillOOM, Signal: int(syscall.SIGKILL)}
		if f.Wait.Signaled {
			v.Signal = f.Wait.Signal
		}
		return v
	case len(f.Log) > 0:
		return verdict{Status: sandbox.StatusSetupFailed, Error: "runsc failed: " + strings.Join(f.Log, "; ")}
	case f.Wait.Err != nil:
		return verdict{Status: sandbox.StatusSetupFailed, Error: "wait for runsc: " + f.Wait.Err.Error()}
	case f.Wait.Signaled:
		return verdict{Status: sandbox.StatusKilled, Reason: sandbox.KillSupervisorLost, Signal: f.Wait.Signal}
	case f.Wait.Exit == runscFailure:
		return verdict{Status: sandbox.StatusSetupFailed, Error: "runsc ended with the status 128, which is the status of its own failures and may be the command's: it is not signed as the command's exit code"}
	}
	return verdict{Status: sandbox.StatusExited, ExitCode: f.Wait.Exit}
}

// readLog returns the messages of the error lines in the JSON log runsc
// wrote. A line that is not JSON, or has no message, is kept whole: a failure
// that the log shows is never dropped for its form.
func readLog(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var e struct {
			Msg   string `json:"msg"`
			Level string `json:"level"`
		}
		switch err := json.Unmarshal(line, &e); {
		case err != nil:
			out = append(out, text(string(line)))
		case e.Level == "error" || e.Level == "":
			msg := e.Msg
			if msg == "" {
				msg = string(line)
			}
			out = append(out, text(msg))
		}
	}
	return out, nil
}

// text makes s fit a Result: valid UTF-8 and bounded.
func text(s string) string {
	const limit = 1024
	s = strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", "?"), "?")
	if len(s) > limit {
		s = s[:limit]
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
		s += "..."
	}
	return s
}

// verifyApplied compares what the kernel says is in force on the session's
// group with what the Spec asked for. A command does not start on a group
// that holds another value: the limit it would run under is not the policy's.
func verifyApplied(l sandbox.Limits, a cgroup.Applied, pageSize int64) error {
	var bad []string
	if v, limited := l.MemoryBytes.Get(); limited {
		got, err := strconv.ParseInt(a.MemoryMax, 10, 64)
		if err != nil || got > v || v-got >= pageSize {
			bad = append(bad, fmt.Sprintf("memory.max is %s, asked %d", strconv.Quote(a.MemoryMax), v))
		}
	} else if a.MemoryMax != "max" {
		bad = append(bad, fmt.Sprintf("memory.max is %s, asked none", strconv.Quote(a.MemoryMax)))
	}
	if _, limited := l.CPUMillis.Get(); limited {
		if strings.HasPrefix(a.CPUMax, "max") || a.CPUMax == "" {
			bad = append(bad, fmt.Sprintf("cpu.max is %s, asked a quota", strconv.Quote(a.CPUMax)))
		}
	} else if !strings.HasPrefix(a.CPUMax, "max") {
		bad = append(bad, fmt.Sprintf("cpu.max is %s, asked none", strconv.Quote(a.CPUMax)))
	}
	if !a.SwapUnavailable && a.MemorySwapMax != "0" {
		bad = append(bad, fmt.Sprintf("memory.swap.max is %s, asked 0", strconv.Quote(a.MemorySwapMax)))
	}
	if a.PIDsMax != "max" {
		bad = append(bad, fmt.Sprintf("pids.max is %s, asked none", strconv.Quote(a.PIDsMax)))
	}
	if len(bad) > 0 {
		return fmt.Errorf("the limits in force are not the policy's: %s", strings.Join(bad, "; "))
	}
	return nil
}

// guardWriter hands output to a writer of the caller and stops at its first
// error: the rest of the stream is discarded, and the command is never
// blocked or stopped for the sake of a reader that went away.
type guardWriter struct {
	w      io.Writer
	failed bool
}

func (g *guardWriter) Write(p []byte) (int, error) {
	if g.w == nil || g.failed {
		return len(p), nil
	}
	if _, err := g.w.Write(p); err != nil {
		g.failed = true
	}
	return len(p), nil
}

// mergeEnv returns base with extra added: a repeated name keeps its first
// place and takes its last value.
func mergeEnv(base, extra []string) []string {
	out := make([]string, 0, len(base)+len(extra))
	at := map[string]int{}
	for _, e := range append(append([]string(nil), base...), extra...) {
		name, _, _ := strings.Cut(e, "=")
		if i, ok := at[name]; ok {
			out[i] = e
			continue
		}
		at[name] = len(out)
		out = append(out, e)
	}
	return out
}

// checkText refuses a string that is not valid UTF-8 or holds a NUL byte.
func checkText(what, v string) error {
	if !utf8.ValidString(v) || strings.ContainsRune(v, 0) {
		return fmt.Errorf("%w: %s is not valid UTF-8 or holds a NUL byte", sandbox.ErrInvalid, what)
	}
	return nil
}

// checkExec refuses what Exec is not asked to attempt.
func checkExec(argv []string, opts sandbox.ExecOptions, wall int64, limited bool) error {
	if len(argv) == 0 {
		return fmt.Errorf("%w: an empty command", sandbox.ErrInvalid)
	}
	for i, a := range argv {
		if err := checkText(fmt.Sprintf("argument %d", i), a); err != nil {
			return err
		}
	}
	for i, e := range opts.Env {
		if err := checkText(fmt.Sprintf("environment entry %d", i), e); err != nil {
			return err
		}
		if eq := strings.IndexByte(e, '='); eq <= 0 {
			return fmt.Errorf("%w: environment entry %d is not NAME=value", sandbox.ErrInvalid, i)
		}
	}
	if err := checkText("the working directory", opts.Workdir); err != nil {
		return err
	}
	if opts.Workdir != "" && !strings.HasPrefix(opts.Workdir, "/") {
		return fmt.Errorf("%w: the working directory is not an absolute path", sandbox.ErrInvalid)
	}
	if opts.Timeout < 0 || (limited && int64(opts.Timeout) > wall) {
		return fmt.Errorf("%w: a timeout of %v is not within the limit of %v", sandbox.ErrUnsupported, opts.Timeout, time.Duration(wall))
	}
	return nil
}
