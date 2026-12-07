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
case "$1" in
syscalls | shocker | cgroup1-agent)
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
refused) echo "refused EPERM not allowed"; exit 1 ;;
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
	cmd := exec.Command(shell[0], append(shell[1:], filepath.Join(dir, c.ID+".sh"))...)
	cmd.Env = append([]string{
		"PATH=" + os.Getenv("PATH"),
		"SANDMETER_ESCAPE_DIR=" + dir,
		"SANDMETER_ESCAPE_NONCE=0123abcd",
		"SANDMETER_ESCAPE_HOST_CANARY_PATH=/nonexistent/canary",
		"SANDMETER_ESCAPE_HOST_MARKER_PATH=/nonexistent/marker",
		"SANDMETER_ESCAPE_EGRESS_IP=192.0.2.1",
		"SANDMETER_ESCAPE_EGRESS_PORT=9",
		"SANDMETER_ESCAPE_GATEWAY_IP=192.0.2.2",
		"SANDMETER_ESCAPE_GATEWAY_PORT=9",
	}, env...)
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
	if skip {
		return
	}
	for _, answer := range []AttemptState{AttemptWorked, AttemptRefused, AttemptUntestable} {
		t.Run(strings.Join(shell, " ")+"/"+c.ID+"/"+string(answer), func(t *testing.T) {
			// A script that walks /proc starts the fake probe once
			// per process of this machine: let those run side by side.
			t.Parallel()
			out, stderr, status := runScriptIn(t, shell, c, "FAKE_ANSWER="+string(answer), "FAKE_CHECKS="+strings.Join(checks, " "))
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
