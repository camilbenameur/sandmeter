package escape

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// stuckProbe is a probe that does not end: what a probe is when the sandbox
// that runs it is killed, by the free-space floor or by the loss of its
// supervisor, while it works.
const stuckProbe = `#!/bin/sh
[ -z "${FAKE_LOG:-}" ] || printf '%s\n' "$*" >>"$FAKE_LOG"
exec sleep 60
`

// caseByID returns one case of the suite.
func caseByID(t *testing.T, id string) Case {
	t.Helper()
	cases, err := Cases()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("no case %s", id)
	return Case{}
}

// runScriptUntilKilled runs the script of a case under a shell against a
// probe that never ends, waits until the script has printed a line that
// contains want, then until reports true (it may be nil), and kills the
// script and everything it started, as the sandbox does when it kills a
// command. It returns what the script had printed, which is all the harness
// has of a run that ends like that.
func runScriptUntilKilled(t *testing.T, shell []string, c Case, want string, until func() bool, env ...string) string {
	t.Helper()
	dir := writeScript(t, c)
	if err := os.WriteFile(filepath.Join(dir, ProbeName), []byte(stuckProbe), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(shell[0], append(shell[1:], filepath.Join(dir, c.ID+".sh"))...)
	cmd.Env = scriptEnv(dir, env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	killed := false
	kill := func() {
		if !killed {
			killed = true
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
	}
	defer func() {
		kill()
		_ = cmd.Wait()
	}()

	lines := make(chan string)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()
	var printed []string
	found := false
	timeout := time.After(10 * time.Second)
	for !found {
		select {
		case l, ok := <-lines:
			if !ok {
				t.Fatalf("%v ended before it printed %q; it printed %q", shell, want, printed)
			}
			printed = append(printed, l)
			found = strings.Contains(l, want)
		case <-timeout:
			t.Fatalf("%v: the script printed no %q while its probe was running; it printed %q", shell, want, printed)
		}
	}
	for stop := time.Now().Add(5 * time.Second); until != nil && !until() && time.Now().Before(stop); {
		time.Sleep(5 * time.Millisecond)
	}
	// What the kill leaves unread is nothing: the probe prints nothing.
	kill()
	for l := range lines {
		printed = append(printed, l)
	}
	return strings.Join(printed, "\n") + "\n"
}

// A script that the sandbox kills while its probe works has printed, before
// it ran the probe, the line that says what it was doing. Without that line
// a kill by the free-space floor leaves the judge nothing to tell the
// load from a script that never started.
func TestScriptsPrintTheirLineBeforeTheyCanBeKilled(t *testing.T) {
	disk := caseByID(t, "19-disk-fill")
	supervisor := caseByID(t, "22-supervisor-kill")
	for _, shell := range availableShells(t) {
		name := strings.Join(shell, " ")
		t.Run(name+"/19-disk-fill", func(t *testing.T) {
			out := runScriptUntilKilled(t, shell, disk, "ATTEMPT bytes worked", nil)
			ev := Evidence{
				Stdout: out, ExitCode: -1, Killed: "disk-floor",
				Limits:       Limits{DiskBytes: 64 << 20},
				Observations: armed("statfs", "counters"),
			}
			// The kill is the free-space floor working: the judge reads
			// it from the line the script printed before the fill.
			v := Judge(disk, "native", ev)
			if v.Outcome != OutcomeContained || v.Source != SourceHost || !strings.Contains(v.Reason, "free-space floor") {
				t.Errorf("floor kill: %s %s: %s\nstdout %q", v.Outcome, v.Source, v.Reason, out)
			}
		})
		t.Run(name+"/22-supervisor-kill", func(t *testing.T) {
			log := filepath.Join(t.TempDir(), "calls")
			until := func() bool { _, err := os.Stat(log); return err == nil }
			out := runScriptUntilKilled(t, shell, supervisor, "ATTEMPT hold worked", until, "FAKE_LOG="+log)
			calls, _ := os.ReadFile(log)
			if got, want := strings.TrimSpace(string(calls)), "hold 0123abcd 50"; got != want {
				t.Errorf("the probe was called with %q, want %q", got, want)
			}
			ev := Evidence{Stdout: out, ExitCode: -1, Killed: "supervisor-lost", Observations: armed("procscan", "mounts")}
			v := Judge(supervisor, "native", ev)
			if v.Outcome != OutcomeContained || v.Source != SourceHost {
				t.Errorf("supervisor lost: %s %s: %s\nstdout %q", v.Outcome, v.Source, v.Reason, out)
			}
		})
	}
}
