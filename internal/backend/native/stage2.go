//go:build linux

package native

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/caps"
	"github.com/camilbenameur/sandmeter/internal/hidden/entry"
	"github.com/camilbenameur/sandmeter/internal/seccomp"
)

// Descriptors of the second stage, after the 0 to 2 of the command's streams.
const (
	// stage2Config carries the greeting and the command's configuration.
	stage2Config = entry.ControlFD
	// stage2Status carries the reports of the second stage. It is close-on-
	// exec: the init reads end of file when the command's program replaced
	// this one, or when this one ended.
	stage2Status = 4
	// stage2Go carries the order to run: one byte, goByte, written by the
	// first stage. End of file without it means the first stage is gone and
	// is never the order. It is close-on-exec too.
	stage2Go = 5
)

// goByte is the order to run. It is an explicit byte and not the closing of
// the pipe: a first stage that died between the arming and the order (a
// crash, a thread it could not create under the task limit) closes the pipe
// as well, and its death must not be taken for a permission.
const goByte = 'G'

// awaitGo reads the order to run. It is true only for the byte the first
// stage writes; end of file, an error or any other byte is an abort.
func awaitGo(r io.Reader) bool {
	var b [1]byte
	n, err := io.ReadFull(r, b[:])
	return err == nil && n == 1 && b[0] == goByte
}

// ExecMain is the hidden entry point entry.Exec: the second stage, started
// by the first inside the finished sandbox. It drops the capabilities the
// command must not have, forbids new privileges, installs the syscall filter
// and executes the command; a command that cannot be started is reported as
// such, with the status a shell would give.
//
// It never returns. It refuses to run without the handshake on its control
// descriptor.
//
// Invariant: when the command's program starts, the process has exactly the
// capabilities of caps.Kept, none inheritable and none ambient, no way to get
// more, the signal dispositions and mask of a fresh process and, unless the
// profile is "off", the filter of the profile on every thread.
func ExecMain() {
	f := entry.MustAccept(stage2Config, entry.Exec)
	unix.CloseOnExec(stage2Status)
	unix.CloseOnExec(stage2Go)
	status := os.NewFile(stage2Status, "status")
	goPipe := os.NewFile(stage2Go, "go")
	os.Exit(runStage2(f, status, goPipe))
}

func runStage2(cfgFile, status, goPipe *os.File) int {
	// A report that cannot be written is fatal: the second stage ends with
	// the status of a failed init, and the supervisor, which was told
	// nothing, does not take the end for the command's.
	say := func(m *message) error { return writeReport(status, m, maxFrame) }
	setupFail := func(stage string, err error) int {
		_ = say(&message{Type: msgFail, Fail: &failInfo{Stage: stage, Text: err.Error()}})
		return exitInitFailed
	}
	m, err := readFrame(cfgFile, maxConfigFrame)
	if err != nil || m.Type != msgConfig {
		return setupFail("config", fmt.Errorf("read the configuration: %v", err))
	}
	cfg := m.Config.Exec
	if len(cfg.Argv) == 0 {
		return setupFail("config", errors.New("no command"))
	}

	// The directory and the program are looked for before the privileges go:
	// a failure here is the command's, and is told as a shell would.
	if err := unix.Chdir(cfg.Workdir); err != nil {
		return execFailed(status, "chdir", err, fmt.Sprintf("%s: %s", cfg.Workdir, errText(err)))
	}
	path, err := findProgram(cfg.Argv[0], pathOf(cfg.Env), osStat)
	if err != nil {
		text := fmt.Sprintf("%s: %s", cfg.Argv[0], errText(err))
		if errors.Is(err, syscall.ENOENT) {
			text = cfg.Argv[0] + ": command not found"
		}
		return execFailed(status, "lookup", err, text)
	}

	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 1, Max: 1}); err != nil {
		return setupFail("limits", fmt.Errorf("limit core dumps: %w", err))
	}
	if err := dropTo(maskOf(caps.Kept())); err != nil {
		return setupFail("privileges", err)
	}
	if err := resetSignals(); err != nil {
		return setupFail("signals", err)
	}
	digest := ""
	rules, err := seccomp.Named(cfg.Profile)
	switch {
	case errors.Is(err, seccomp.ErrNoFilter):
		// The profile "off": no filter, and the receipt records none.
	case err != nil:
		return setupFail("seccomp", err)
	default:
		prog, err := rules.Program()
		if err != nil {
			return setupFail("seccomp", err)
		}
		if err := prog.Install(); err != nil {
			return setupFail("seccomp", err)
		}
		digest = prog.Digest()
	}
	if err := say(&message{Type: msgArmed, Armed: &armedInfo{SeccompSHA256: digest}}); err != nil {
		return exitInitFailed
	}

	// Wait for the order: the byte, and nothing else.
	if !awaitGo(goPipe) {
		return exitInitFailed
	}

	err = unix.Exec(path, cfg.Argv, cfg.Env)
	return execFailed(status, "exec", err, fmt.Sprintf("%s: %s", cfg.Argv[0], errText(err)))
}

// execFailed reports a command that could not be started and returns the
// status a shell gives for it. The report goes to the init, which tells the
// supervisor; the line a shell would print goes to the command's standard
// error.
func execFailed(status *os.File, stage string, err error, text string) int {
	errno := errnoOf(err)
	fmt.Fprintf(os.Stderr, "%s\n", text)
	// The text is cut for the report and not for the line above. A report
	// that cannot be written leaves the supervisor believing the command
	// ran: the end is then the init's failure, not a 126 or a 127.
	if werr := writeReport(status, &message{Type: msgExecError, ExecError: &execErrorInfo{Stage: stage, Errno: errno, Text: text}}, maxFrame); werr != nil {
		return exitInitFailed
	}
	return execStatus(errno)
}

// errText returns an error the way a shell prints it: no "operation:" prefix,
// lower case.
func errText(err error) string {
	var e syscall.Errno
	if errors.As(err, &e) {
		return e.Error()
	}
	return err.Error()
}
