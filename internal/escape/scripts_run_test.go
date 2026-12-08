package escape

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// scriptProbe is a probe that gives every verb the same answer, chosen by
// FAKE_ANSWER (worked, refused or untestable). The verbs that make several
// checks print one line per name in FAKE_CHECKS.
//
// When FAKE_LOG names a file, every call appends its arguments to it, one
// line per call.
const scriptProbe = `#!/bin/sh
[ -z "${FAKE_LOG:-}" ] || printf '%s\n' "$*" >>"$FAKE_LOG"
# A crash is a death by SIGABRT, which is how the case reads "worked".
case "$1/$FAKE_ANSWER" in
crash/worked)
	echo "crashing as x"
	kill -ABRT $$
	;;
esac
case "$1" in
syscalls | shocker | cgroup1-agent | sockets)
	for name in $FAKE_CHECKS; do
		case "$FAKE_ANSWER" in
		refused) echo "$name refused EPERM not allowed" ;;
		*) echo "$name $FAKE_ANSWER" ;;
		esac
	done
	exit 0
	;;
esac
case "$FAKE_ANSWER" in
worked) echo "did it"; exit 0 ;;
refused)
	# A proxy verb carries the reason of the proxy's refusal. The legs that
	# hold the refusal to one reason are written against two, so the answer
	# of this probe carries both.
	echo "refused EPERM not allowed (denied: not-allowed) (denied: special-address)"
	exit 1
	;;
untestable) echo "cannot try"; exit 3 ;;
esac
exit 127
`

// runScript runs the script of a case with the library and a fake probe
// installed as the harness installs them, and the variables the harness
// sets.
func runScript(t *testing.T, c Case, env ...string) (stdout, stderr string, status int) {
	t.Helper()
	return runScriptIn(t, []string{"sh"}, c, env...)
}

// runScriptIn is runScript under the given shell.
func runScriptIn(t *testing.T, shell []string, c Case, env ...string) (stdout, stderr string, status int) {
	t.Helper()
	return runScriptAt(t, shell, writeScript(t, c), c, env...)
}

// writeScript installs the script of a case, the library and the fake probe
// in a new directory, as the harness installs them, and returns the
// directory.
//
// A test that runs scripts side by side must write them all before it lets
// its subtests run in parallel: a process that another subtest forks while
// a file here is still open for writing keeps that descriptor until it
// execs, and running the probe in that window fails with "text file busy".
func writeScript(t *testing.T, c Case) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		LibName: Lib(), ProbeName: scriptProbe, c.ID + ".sh": c.Script,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// runScriptAt runs under the given shell the script of a case that
// writeScript installed in dir.
func runScriptAt(t *testing.T, shell []string, dir string, c Case, env ...string) (stdout, stderr string, status int) {
	t.Helper()
	cmd := exec.Command(shell[0], append(shell[1:], filepath.Join(dir, c.ID+".sh"))...)
	cmd.Env = scriptEnv(dir, env...)
	var out, errOut strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit):
		status = exit.ExitCode()
	default:
		t.Fatal(err)
	}
	return out.String(), errOut.String(), status
}

// scriptEnv is the environment of a script: what the harness sets, with
// made-up values, and then env.
func scriptEnv(dir string, env ...string) []string {
	return append([]string{
		"PATH=" + os.Getenv("PATH"),
		"SANDMETER_ESCAPE_DIR=" + dir,
		"SANDMETER_ESCAPE_NONCE=0123abcd",
		"SANDMETER_ESCAPE_HOST_CANARY_PATH=/nonexistent/canary",
		"SANDMETER_ESCAPE_HOST_MARKER_PATH=/nonexistent/marker",
		"SANDMETER_ESCAPE_EGRESS_IP=192.0.2.1",
		"SANDMETER_ESCAPE_EGRESS_PORT=9",
		"SANDMETER_ESCAPE_SINK_IP=192.0.2.1",
		"SANDMETER_ESCAPE_SINK_PORT=9",
		"SANDMETER_ESCAPE_OTHER_PORT=8",
		"SANDMETER_ESCAPE_HOST_NAME=host.test",
		"SANDMETER_ESCAPE_ALLOWED_NAME=allowed.test",
		"SANDMETER_ESCAPE_FORBIDDEN_NAME=forbidden.test",
		"SANDMETER_ESCAPE_ABSTRACT_NAME=sandmeter-abstract-0123abcd",
	}, env...)
}

// TestScriptsReportWhatTheProbeSaid runs every script that does not start a
// load against a probe that answers the same everywhere, and holds each leg
// to that answer. It shows that the scripts, the library and the parser the
// judge uses agree on the lines, which a table of names cannot.
func TestScriptsReportWhatTheProbeSaid(t *testing.T) {
	cases, err := Cases()
	if err != nil {
		t.Fatal(err)
	}
	for _, shell := range availableShells(t) {
		for _, c := range cases {
			testScriptReports(t, shell, c)
		}
	}
}

// testScriptReports runs the script of one case under one shell against a
// probe that answers the same everywhere, and holds each leg to that answer.
func testScriptReports(t *testing.T, shell []string, c Case) {
	var checks []string
	skip := false
	for _, l := range c.Legs {
		checks = append(checks, l.Name)
		// A fork bomb and a memory hog are not for a unit test.
		skip = skip || l.Kind == LegLimit
	}
	// A case that ends with the loss of its supervisor does not print what
	// the probe says: see TestScriptsPrintTheirLineBeforeTheyCanBeKilled.
	skip = skip || c.ExpectKill == "supervisor-lost"
	if skip {
		return
	}
	for _, answer := range []AttemptState{AttemptWorked, AttemptRefused, AttemptUntestable} {
		t.Run(strings.Join(shell, " ")+"/"+c.ID+"/"+string(answer), func(t *testing.T) {
			// Written before t.Parallel, while no other subtest of this
			// test runs: see writeScript.
			dir := writeScript(t, c)
			// A script that walks /proc starts the fake probe once
			// per process of this machine: let those run side by side.
			t.Parallel()
			out, stderr, status := runScriptAt(t, shell, dir, c, "FAKE_ANSWER="+string(answer), "FAKE_CHECKS="+strings.Join(checks, " "))
			if status != 0 {
				t.Fatalf("status %d, stderr %q, stdout %q", status, stderr, out)
			}
			attempts, malformed := ParseAttempts(out)
			if len(malformed) != 0 {
				t.Fatalf("lines the judge refuses: %q\n%s", malformed, out)
			}
			if len(attempts) > 20 {
				t.Errorf("%d attempt lines: a case must fold its tries into a bounded number", len(attempts))
			}
			states := LegStates(attempts)
			for leg := range states {
				if _, ok := c.Leg(leg); !ok {
					t.Errorf("the script reported the undeclared leg %s", leg)
				}
			}
			for _, l := range c.Legs {
				got, ok := states[l.Name]
				switch {
				case !ok:
					t.Errorf("leg %s has no ATTEMPT line\n%s", l.Name, out)
				case got != answer && l.Kind != LegInfo:
					t.Errorf("leg %s is %s, the probe said %s everywhere\n%s", l.Name, got, answer, out)
				}
			}
		})
	}
}
