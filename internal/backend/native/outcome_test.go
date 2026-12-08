//go:build linux

package native

import (
	"strings"
	"syscall"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// wait statuses as the kernel encodes them.
func exited(code int) syscall.WaitStatus { return syscall.WaitStatus(code << 8) }
func signalled(sig int) syscall.WaitStatus {
	return syscall.WaitStatus(sig) // low 7 bits: the signal, no core flag
}

func TestJudge(t *testing.T) {
	child := func(kind string, v int) *childInfo { return &childInfo{Kind: kind, Value: v} }
	for _, tc := range []struct {
		name string
		f    facts
		want outcome
		// mention is a text the error must hold.
		mention string
	}{
		{
			name: "exits by itself",
			f:    facts{Started: true, InitReaped: true, InitStatus: exited(3), Child: child("exited", 3)},
			want: outcome{Status: sandbox.StatusExited, ExitCode: 3},
		},
		{
			name: "exits with 0",
			f:    facts{Started: true, InitReaped: true, InitStatus: exited(0), Child: child("exited", 0)},
			want: outcome{Status: sandbox.StatusExited},
		},
		{
			name: "dies of its own signal",
			f:    facts{Started: true, InitReaped: true, InitStatus: exited(128 + 11), Child: child("signalled", 11)},
			want: outcome{Status: sandbox.StatusSignalled, Signal: 11},
		},
		{
			name: "mistyped command",
			f: facts{Started: false, InitReaped: true, InitStatus: exited(127),
				ExecError: &execErrorInfo{Stage: "lookup", Errno: int(syscall.ENOENT), Text: "nope: command not found"}},
			want: outcome{Status: sandbox.StatusExecFailed, ExitCode: 127, Error: "nope: command not found"},
		},
		{
			name: "not executable",
			f: facts{Started: true, InitReaped: true, InitStatus: exited(126),
				ExecError: &execErrorInfo{Stage: "exec", Errno: int(syscall.EACCES), Text: "x: permission denied"}},
			want: outcome{Status: sandbox.StatusExecFailed, ExitCode: 126, Error: "x: permission denied"},
		},
		{
			name: "missing working directory is not found",
			f: facts{InitReaped: true, InitStatus: exited(127),
				ExecError: &execErrorInfo{Stage: "chdir", Errno: int(syscall.ENOENT), Text: "/x: no such file or directory"}},
			want: outcome{Status: sandbox.StatusExecFailed, ExitCode: 127, Error: "/x: no such file or directory"},
		},
		{
			name: "exec error that the init's status contradicts",
			f: facts{Started: true, InitReaped: true, InitStatus: exited(0),
				ExecError: &execErrorInfo{Errno: int(syscall.ENOENT), Text: "x"}},
			want:    outcome{Status: sandbox.StatusKilled, KillReason: sandbox.KillInitLost},
			mention: "status 0",
		},
		{
			name: "set-up failure reported by the init",
			f: facts{InitReaped: true, InitStatus: exited(125),
				Fail: &failInfo{Stage: "root", Text: "mount proc: EPERM"}},
			want: outcome{Status: sandbox.StatusSetupFailed, Error: "root: mount proc: EPERM"},
		},
		{
			name: "set-up failure wins over a cause",
			f: facts{InitReaped: true, InitStatus: exited(125), Cause: sandbox.KillCancelled,
				Fail: &failInfo{Stage: "posture", Text: "x"}},
			want: outcome{Status: sandbox.StatusSetupFailed, Error: "posture: x"},
		},
		{
			name: "wall timeout",
			f:    facts{Started: true, InitReaped: true, InitStatus: exited(128 + 15), Child: child("signalled", 15), Cause: sandbox.KillWallTimeout},
			want: outcome{Status: sandbox.StatusKilled, KillReason: sandbox.KillWallTimeout, Signal: 15},
		},
		{
			name: "stopped",
			f:    facts{Started: true, InitReaped: true, InitStatus: exited(128 + 9), Child: child("signalled", 9), Cause: sandbox.KillStopped},
			want: outcome{Status: sandbox.StatusKilled, KillReason: sandbox.KillStopped, Signal: 9},
		},
		{
			name: "cancelled while the command ignored the signal and exited 0",
			f:    facts{Started: true, InitReaped: true, InitStatus: exited(0), Child: child("exited", 0), Cause: sandbox.KillCancelled},
			want: outcome{Status: sandbox.StatusKilled, KillReason: sandbox.KillCancelled},
		},
		{
			name: "disk floor",
			f:    facts{Started: true, InitReaped: true, InitStatus: exited(128 + 9), Child: child("signalled", 9), Cause: sandbox.KillDiskFloor},
			want: outcome{Status: sandbox.StatusKilled, KillReason: sandbox.KillDiskFloor, Signal: 9},
		},
		{
			name: "oom wins over a cause",
			f:    facts{Started: true, InitReaped: true, InitStatus: exited(128 + 9), Child: child("signalled", 9), Cause: sandbox.KillStopped, OOM: true},
			want: outcome{Status: sandbox.StatusKilled, KillReason: sandbox.KillOOM, Signal: 9},
		},
		{
			name: "oom that took the init as well",
			f:    facts{Started: true, InitReaped: true, InitStatus: signalled(9), OOM: true},
			want: outcome{Status: sandbox.StatusKilled, KillReason: sandbox.KillOOM},
		},
		{
			name: "oom that left the command alive",
			f:    facts{Started: true, InitReaped: true, InitStatus: exited(0), Child: child("exited", 0), OOM: true},
			want: outcome{Status: sandbox.StatusKilled, KillReason: sandbox.KillOOM},
		},
		{
			name: "init killed without a word",
			f:    facts{Started: true, InitReaped: true, InitStatus: signalled(9)},
			want: outcome{Status: sandbox.StatusKilled, KillReason: sandbox.KillInitLost}, mention: "signal 9",
		},
		{
			name: "init gone with a cause recorded",
			f:    facts{Started: true, InitReaped: true, InitStatus: signalled(9), Cause: sandbox.KillWallTimeout},
			want: outcome{Status: sandbox.StatusKilled, KillReason: sandbox.KillWallTimeout},
		},
		{
			name: "init gone before the command was released",
			f:    facts{InitReaped: true, InitStatus: exited(1)},
			want: outcome{Status: sandbox.StatusSetupFailed}, mention: "exited with status 1",
		},
		{
			name: "ended before the command started",
			f:    facts{InitReaped: true, InitStatus: signalled(9), Cause: sandbox.KillCancelled},
			want: outcome{Status: sandbox.StatusSetupFailed}, mention: "cancelled",
		},
		{
			name: "a failure after the order to run is not a set-up failure",
			f: facts{Started: true, InitReaped: true, InitStatus: exited(125),
				Fail: &failInfo{Stage: "protocol", Text: "a \"go\" message in phase 2"}},
			want: outcome{Status: sandbox.StatusKilled, KillReason: sandbox.KillInitLost}, mention: "started=true",
		},
		{
			name: "a failure after the order keeps the cause that was recorded",
			f: facts{Started: true, InitReaped: true, InitStatus: signalled(9), Cause: sandbox.KillWallTimeout,
				Fail: &failInfo{Stage: "control", Text: "x"}},
			want: outcome{Status: sandbox.StatusKilled, KillReason: sandbox.KillWallTimeout}, mention: "may have run",
		},
		{
			name: "the report and the init's status disagree",
			f:    facts{Started: true, InitReaped: true, InitStatus: exited(7), Child: child("exited", 0)},
			want: outcome{Status: sandbox.StatusKilled, KillReason: sandbox.KillInitLost}, mention: "status 0 and ended with status 7",
		},
		{
			name: "signalled report against an exit",
			f:    facts{Started: true, InitReaped: true, InitStatus: exited(0), Child: child("signalled", 9)},
			want: outcome{Status: sandbox.StatusKilled, KillReason: sandbox.KillInitLost}, mention: "status 137",
		},
		{
			name: "a report from an init that was not waited for",
			f:    facts{Started: true, Child: child("exited", 0)},
			want: outcome{Status: sandbox.StatusKilled, KillReason: sandbox.KillInitLost}, mention: "not waited for",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := judge(tc.f)
			if tc.mention != "" {
				if !strings.Contains(got.Error, tc.mention) {
					t.Errorf("error %q does not mention %q", got.Error, tc.mention)
				}
				got.Error = tc.want.Error // compared by mention
			}
			if got != tc.want {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestCausesAreFirstWinsAndStopAtTheReport(t *testing.T) {
	var c causes
	if !c.record(sandbox.KillWallTimeout) {
		t.Fatal("the first cause was not recorded")
	}
	if c.record(sandbox.KillStopped) || c.reason != sandbox.KillWallTimeout {
		t.Errorf("a second cause replaced the first: %q", c.reason)
	}

	// A timer that fires after the init reported the end of the command did
	// not end it.
	var late causes
	late.finish()
	if late.record(sandbox.KillWallTimeout) || late.reason != "" {
		t.Errorf("a cause was recorded after the command had ended: %q", late.reason)
	}
}

func TestExecStatus(t *testing.T) {
	for errno, want := range map[syscall.Errno]int{
		syscall.ENOENT: 127, syscall.EACCES: 126, syscall.ENOEXEC: 126, syscall.ENOTDIR: 126, syscall.E2BIG: 126,
	} {
		if got := execStatus(int(errno)); got != want {
			t.Errorf("%v: %d, want %d", errno, got, want)
		}
	}
}

func TestInitExitCode(t *testing.T) {
	if got := initExitCode(signalled(9)); got != 137 {
		t.Errorf("killed by 9: %d", got)
	}
	if got := initExitCode(exited(42)); got != 42 {
		t.Errorf("exit 42: %d", got)
	}
}
