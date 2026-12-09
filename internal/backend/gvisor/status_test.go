//go:build linux

package gvisor

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/cgroup"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

func ptr(v int64) *int64 { return &v }

func TestClassifyTable(t *testing.T) {
	kill := int(syscall.SIGKILL)
	for name, tc := range map[string]struct {
		facts endFacts
		want  verdict
		in    string // text the error must hold
	}{
		"exited with a status":                   {endFacts{Witness: true, Wait: waitOutcome{Exit: 7}}, verdict{Status: sandbox.StatusExited, ExitCode: 7}, ""},
		"exited with zero":                       {endFacts{Witness: true, Wait: waitOutcome{}}, verdict{Status: sandbox.StatusExited}, ""},
		"a signal death inside":                  {endFacts{Witness: true, Wait: waitOutcome{Exit: 137}}, verdict{Status: sandbox.StatusExited, ExitCode: 137}, ""},
		"the sandbox ended it":                   {endFacts{Cause: sandbox.KillWallTimeout, Wait: waitOutcome{Signaled: true, Signal: kill}}, verdict{Status: sandbox.StatusKilled, Reason: sandbox.KillWallTimeout, Signal: kill}, ""},
		"a cause wins over a log":                {endFacts{Cause: sandbox.KillStopped, Log: []string{"boom"}, Wait: waitOutcome{Exit: 128}}, verdict{Status: sandbox.StatusKilled, Reason: sandbox.KillStopped, Signal: kill}, ""},
		"a cause wins over oom":                  {endFacts{Cause: sandbox.KillCancelled, OOMKills: ptr(2), Wait: waitOutcome{Signaled: true, Signal: kill}}, verdict{Status: sandbox.StatusKilled, Reason: sandbox.KillCancelled, Signal: kill}, ""},
		"a kill by the kernel":                   {endFacts{OOMKills: ptr(1), Wait: waitOutcome{Signaled: true, Signal: kill}}, verdict{Status: sandbox.StatusKilled, Reason: sandbox.KillOOM, Signal: kill}, ""},
		"oom with a log":                         {endFacts{OOMKills: ptr(1), Log: []string{"sandbox died"}, Wait: waitOutcome{Exit: 128}}, verdict{Status: sandbox.StatusKilled, Reason: sandbox.KillOOM, Signal: kill}, ""},
		"a kill count and a status":              {endFacts{Witness: true, OOMKills: ptr(1), Wait: waitOutcome{Exit: 3}}, verdict{Status: sandbox.StatusExited, ExitCode: 3}, ""},
		"no kills counted":                       {endFacts{OOMKills: ptr(0), Wait: waitOutcome{Signaled: true, Signal: kill}}, verdict{Status: sandbox.StatusKilled, Reason: sandbox.KillSupervisorLost, Signal: kill}, ""},
		"a log line":                             {endFacts{Log: []string{"creating container: boom"}, Wait: waitOutcome{Exit: 128}}, verdict{Status: sandbox.StatusSetupFailed}, "creating container: boom"},
		"a log line and exit 0":                  {endFacts{Log: []string{"late failure"}, Wait: waitOutcome{}}, verdict{Status: sandbox.StatusSetupFailed}, "late failure"},
		"status 128 and a clean log":             {endFacts{Witness: true, Wait: waitOutcome{Exit: 128}}, verdict{Status: sandbox.StatusExited, ExitCode: 128}, ""},
		"status 128, a clean log and no witness": {endFacts{Wait: waitOutcome{Exit: 128}}, verdict{Status: sandbox.StatusSetupFailed}, "status 128"},
		"status 2 and no witness":                {endFacts{Wait: waitOutcome{Exit: 2}}, verdict{Status: sandbox.StatusSetupFailed}, "status 2"},
		"status 0 and no witness":                {endFacts{Wait: waitOutcome{}}, verdict{Status: sandbox.StatusSetupFailed}, "did not report"},
		"no witness, with the output":            {endFacts{Wait: waitOutcome{Exit: 128}, Stderr: "unknown flag: --overlay2"}, verdict{Status: sandbox.StatusSetupFailed}, "did not report"},
		"a wait that failed":                     {endFacts{Wait: waitOutcome{Err: errors.New("wait: no child")}}, verdict{Status: sandbox.StatusSetupFailed}, "no child"},
		"a runsc killed":                         {endFacts{Wait: waitOutcome{Signaled: true, Signal: int(syscall.SIGSEGV)}}, verdict{Status: sandbox.StatusKilled, Reason: sandbox.KillSupervisorLost, Signal: int(syscall.SIGSEGV)}, ""},
	} {
		got := classify(tc.facts)
		errText := got.Error
		if tc.in != "" && !strings.Contains(errText, tc.in) {
			t.Errorf("%s: error %q lacks %q", name, errText, tc.in)
		}
		if tc.facts.Stderr != "" && strings.Contains(errText, tc.facts.Stderr) {
			t.Errorf("%s: error %q holds the shared output, which the workload can steer", name, errText)
		}
		got.Error = ""
		if got != tc.want {
			t.Errorf("%s: %+v, want %+v", name, got, tc.want)
		}
	}
}

func TestOutcomeOfRealProcesses(t *testing.T) {
	run := func(script string) waitOutcome {
		cmd := exec.Command("/bin/sh", "-c", script)
		err := cmd.Run()
		return outcomeOf(err, cmd.ProcessState)
	}
	if got := run("exit 0"); got != (waitOutcome{}) {
		t.Errorf("exit 0: %+v", got)
	}
	if got := run("exit 7"); got != (waitOutcome{Exit: 7}) {
		t.Errorf("exit 7: %+v", got)
	}
	if got := run("exit 128"); got != (waitOutcome{Exit: 128}) {
		t.Errorf("exit 128: %+v", got)
	}
	if got := run("kill -9 $$"); got != (waitOutcome{Signaled: true, Signal: 9}) {
		t.Errorf("kill: %+v", got)
	}
	if got := outcomeOf(errors.New("odd"), nil); got.Err == nil {
		t.Errorf("an error without a process state: %+v", got)
	}
}

func TestReadLogKeepsEveryFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runsc.log")
	if _, err := readLog(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a log that was never written: %v", err)
	}
	content := strings.Join([]string{
		`{"msg":"creating container: a","level":"error","time":"2026-12-07T10:00:00Z"}`,
		``,
		`{"msg":"a warning","level":"warning"}`,
		`not json at all`,
		`{"level":"error"}`,
		`{"msg":"no level"}`,
	}, "\n")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readLog(path)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"creating container: a", "not json at all", `{"level":"error"}`, "no level"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("messages %q, want %q", got, want)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readLog(path); err != nil || len(got) != 0 {
		t.Errorf("an empty log: %q, %v", got, err)
	}
}

func TestTextBoundsAndCleans(t *testing.T) {
	got := text("a\x00b\xff" + strings.Repeat("é", 2000))
	if len(got) > 1100 || strings.ContainsRune(got, 0) || !strings.HasSuffix(got, "...") {
		t.Errorf("%d bytes: %q...", len(got), got[:20])
	}
}

func TestVerifyApplied(t *testing.T) {
	limits := sandbox.Limits{CPUMillis: sandbox.AtMost(1500), MemoryBytes: sandbox.AtMost(512<<20 + 100), PIDs: sandbox.NoLimit()}
	good := cgroup.Applied{CPUMax: "150000 100000", MemoryMax: "536870912", MemorySwapMax: "0", PIDsMax: "max"}
	if err := verifyApplied(limits, good, 4096); err != nil {
		t.Fatalf("the values the kernel rounds to: %v", err)
	}
	none := sandbox.Limits{CPUMillis: sandbox.NoLimit(), MemoryBytes: sandbox.NoLimit(), PIDs: sandbox.NoLimit()}
	if err := verifyApplied(none, cgroup.Applied{CPUMax: "max 100000", MemoryMax: "max", SwapUnavailable: true, PIDsMax: "max"}, 4096); err != nil {
		t.Fatalf("no limits and no swap file: %v", err)
	}
	// A host guard on the task count is what the session group holds, and
	// that is what is checked.
	guarded := limits
	guarded.PIDs = sandbox.AtMost(hostTaskGuard)
	withGuard := good
	withGuard.PIDsMax = fmt.Sprint(hostTaskGuard)
	if err := verifyApplied(guarded, withGuard, 4096); err != nil {
		t.Errorf("the host guard: %v", err)
	}
	if err := verifyApplied(guarded, good, 4096); err == nil {
		t.Error("no task limit where the guard was asked: accepted")
	}
	for name, change := range map[string]func(*cgroup.Applied){
		"no memory limit":       func(a *cgroup.Applied) { a.MemoryMax = "max" },
		"a smaller memory":      func(a *cgroup.Applied) { a.MemoryMax = "268435456" },
		"a larger memory":       func(a *cgroup.Applied) { a.MemoryMax = "1073741824" },
		"a memory not a number": func(a *cgroup.Applied) { a.MemoryMax = "lots" },
		"no processor limit":    func(a *cgroup.Applied) { a.CPUMax = "max 100000" },
		"swap allowed":          func(a *cgroup.Applied) { a.MemorySwapMax = "max" },
		"a task limit":          func(a *cgroup.Applied) { a.PIDsMax = "100" },
	} {
		a := good
		change(&a)
		if err := verifyApplied(limits, a, 4096); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := verifyApplied(none, cgroup.Applied{CPUMax: "100000 100000", MemoryMax: "max", MemorySwapMax: "0", PIDsMax: "max"}, 4096); err == nil {
		t.Error("a processor limit nobody asked for: accepted")
	}
}

func TestMergeEnvKeepsThePlaceAndTakesTheLastValue(t *testing.T) {
	got := mergeEnv([]string{"A=1", "B=2", "A=3"}, []string{"B=4", "C=5"})
	if strings.Join(got, " ") != "A=3 B=4 C=5" {
		t.Errorf("%v", got)
	}
	if got := mergeEnv(nil, nil); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

func TestGuardWriterStopsAtTheFirstError(t *testing.T) {
	g := &guardWriter{}
	if n, err := g.Write([]byte("abc")); n != 3 || err != nil {
		t.Errorf("a nil writer: %d %v", n, err)
	}
	w := &failingWriter{}
	g = &guardWriter{w: w}
	for i := 0; i < 3; i++ {
		if n, err := g.Write([]byte("abc")); n != 3 || err != nil {
			t.Errorf("write %d: %d %v", i, n, err)
		}
	}
	if w.calls != 1 {
		t.Errorf("the writer was called %d times", w.calls)
	}
}

// The processes of a sandbox that has been compromised hold the error log
// open: what they write must not make the worker read, or a record carry,
// more than a bound.
func TestReadLogIsBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runsc.log")
	line := `{"msg":"` + strings.Repeat("x", 300) + `","level":"error"}` + "\n"
	var big strings.Builder
	for big.Len() < 4*maxLogBytes {
		big.WriteString(line)
	}
	if err := os.WriteFile(path, []byte(big.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != maxLogLines+1 || !strings.Contains(got[len(got)-1], "dropped") {
		t.Fatalf("%d messages, last %q: want %d and a note that the rest was dropped", len(got), got[len(got)-1], maxLogLines)
	}
	v := classify(endFacts{Log: got, Wait: waitOutcome{Exit: 128}})
	if v.Status != sandbox.StatusSetupFailed || len(v.Error) > 1100 {
		t.Errorf("status %s, error of %d bytes: want it bounded", v.Status, len(v.Error))
	}

	// One line longer than the bound, with no newline at all.
	if err := os.WriteFile(path, []byte(strings.Repeat("y", 3*maxLogBytes)), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = readLog(path)
	if err != nil || len(got) != 2 || len(got[0]) > 1100 {
		t.Errorf("an endless line: %d messages, %v", len(got), err)
	}
}

func TestReadWitnessLooksAtTheEndOfTheDebugLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "debug.log")
	if _, err := readWitness(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a log that was never written: %v", err)
	}
	pad := strings.Repeat("I1208 10:00:00.000000 1 cli.go:1] some line\n", 5000)
	for name, tc := range map[string]struct {
		content string
		want    bool
	}{
		"empty":                   {"", false},
		"the line at the end":     {pad + "I1208 10:00:01.000000 1 cli.go:322] Exiting with status: 0\n", true},
		"a failure at the end":    {pad + "W1208 10:00:01.000000 1 cli.go:331] Failure to execute command, err: 1\n", false},
		"the line past the bound": {"I1208 10:00:01.000000 1 cli.go:322] Exiting with status: 0\n" + pad + pad, false},
	} {
		if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := readWitness(path)
		if err != nil || got != tc.want {
			t.Errorf("%s: %v, %v, want %v", name, got, err, tc.want)
		}
	}
}
