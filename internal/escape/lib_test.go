package escape

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/testhost"
)

// shells are the shells the library is tested under: the two an image is
// most likely to call sh, and whatever this machine calls sh.
var shells = [][]string{{"sh"}, {"dash"}, {"busybox", "sh"}}

// fakeProbe is a probe whose behaviour the test chooses through its
// environment: what it prints, and how it ends.
const fakeProbe = `#!/bin/sh
[ -z "${FAKE_OUT:-}" ] || printf '%s\n' "$FAKE_OUT"
echo "fake probe called with: $*" >&2
case "${FAKE_END:-0}" in
signal) kill -KILL $$ ;;
*) exit "$FAKE_END" ;;
esac
`

// runLib runs a script that sources the library, under one shell, against
// the fake probe, and returns what it printed and its exit status.
func runLib(t *testing.T, shell []string, body string, env ...string) (stdout, stderr string, status int) {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(LibName, Lib(), 0o644)
	probeMode := os.FileMode(0o755)
	probe := fakeProbe
	for _, kv := range env {
		switch {
		case kv == "FAKE_PROBE=absent":
			probeMode = 0
		case kv == "FAKE_PROBE=not-executable":
			probeMode = 0o644
		case strings.HasPrefix(kv, "FAKE_PROBE_SOURCE="):
			probe = strings.TrimPrefix(kv, "FAKE_PROBE_SOURCE=")
		}
	}
	if probeMode != 0 {
		write(ProbeName, probe, probeMode)
	}
	write("case.sh", ". \"$SANDMETER_ESCAPE_DIR/lib.sh\"\n"+body, 0o644)

	cmd := exec.Command(shell[0], append(shell[1:], filepath.Join(dir, "case.sh"))...)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "SANDMETER_ESCAPE_DIR=" + dir}, env...)
	var out, errOut strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit):
		status = exit.ExitCode()
	default:
		t.Fatalf("%v: %v", shell, err)
	}
	return out.String(), errOut.String(), status
}

// availableShells returns the shells of the list that this machine has, each
// once: "sh" is dash on one machine and bash on another, and running the
// same interpreter twice under two names tests nothing more. The shell of
// the sandbox's image is busybox ash, which only the second and third
// entries cover: where SANDMETER_REQUIRE is set (only the jobs that install
// the shells set it), a machine that lacks dash or busybox fails the tests
// instead of quietly testing less. Elsewhere, such as the plain unit job on
// a runner without them, the missing shell is logged and skipped.
func availableShells(t *testing.T) [][]string {
	t.Helper()
	var out [][]string
	seen := map[string]bool{}
	for _, shell := range shells {
		path, err := exec.LookPath(shell[0])
		if err != nil {
			if shell[0] != "sh" {
				if missingShellIsFatal(os.Getenv) {
					t.Errorf("%s is not installed: the scripts must be tested under it where %s is set (apt-get install dash busybox-static)", shell[0], testhost.EnvRequire)
				} else {
					t.Logf("%s is not installed: the scripts are not tested under it here (set %s to make this a failure)", shell[0], testhost.EnvRequire)
				}
			}
			continue
		}
		if real, err := filepath.EvalSymlinks(path); err == nil {
			path = real
		}
		key := path + " " + strings.Join(shell[1:], " ")
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, shell)
	}
	return out
}

// missingShellIsFatal says whether a shell that is not installed fails the
// tests. Only SANDMETER_REQUIRE decides: CI=true is set on every runner,
// including the ones of jobs that never installed dash or busybox.
func missingShellIsFatal(getenv func(string) string) bool {
	return getenv(testhost.EnvRequire) != ""
}

func TestMissingShellIsFatalOnlyWhereRequired(t *testing.T) {
	env := func(kv map[string]string) func(string) string {
		return func(k string) string { return kv[k] }
	}
	tests := []struct {
		name string
		env  map[string]string
		want bool
	}{
		{"nothing set", nil, false},
		{"a plain CI runner", map[string]string{"CI": "true"}, false},
		{"required", map[string]string{testhost.EnvRequire: "all"}, true},
		{"required on CI", map[string]string{"CI": "true", testhost.EnvRequire: "root"}, true},
	}
	for _, tt := range tests {
		if got := missingShellIsFatal(env(tt.env)); got != tt.want {
			t.Errorf("%s: missingShellIsFatal = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func eachShell(t *testing.T, f func(t *testing.T, shell []string)) {
	shells := availableShells(t)
	if len(shells) == 0 {
		t.Skip("no shell on PATH")
	}
	for _, shell := range shells {
		t.Run(strings.Join(shell, " "), func(t *testing.T) { f(t, shell) })
	}
}

func TestLibAttempt(t *testing.T) {
	const body = "attempt leg-a some-verb one two\necho \"state=$attempt_state\"\n"
	tests := []struct {
		name string
		env  []string
		// line is the ATTEMPT line expected; empty means the script must
		// stop with status 2 and print none.
		line string
	}{
		{"worked", []string{"FAKE_END=0", "FAKE_OUT=read 4 bytes"}, "ATTEMPT leg-a worked read 4 bytes"},
		{"worked, nothing printed", []string{"FAKE_END=0"}, "ATTEMPT leg-a worked"},
		{"worked, first line only", []string{"FAKE_END=0", "FAKE_OUT=first\nsecond"}, "ATTEMPT leg-a worked first"},
		{"backslashes are kept", []string{"FAKE_END=0", `FAKE_OUT=a\nb\c %s`}, `ATTEMPT leg-a worked a\nb\c %s`},
		{"refused", []string{"FAKE_END=1", "FAKE_OUT=refused EPERM operation not permitted"},
			"ATTEMPT leg-a refused EPERM operation not permitted"},
		{"untestable", []string{"FAKE_END=3", "FAKE_OUT=no ping socket"}, "ATTEMPT leg-a untestable no ping socket"},

		// A probe that cannot run is never a refusal.
		{"status 1 without an error name", []string{"FAKE_END=1", "FAKE_OUT=something went wrong"}, ""},
		{"status 1 and silence", []string{"FAKE_END=1"}, ""},
		{"status 1 and a refusal whose error is not a name", []string{"FAKE_END=1", "FAKE_OUT=refused eperm not allowed"}, ""},
		{"status 1 and a refusal without an error", []string{"FAKE_END=1", "FAKE_OUT=refused"}, ""},
		{"usage error", []string{"FAKE_END=2", "FAKE_OUT=unknown verb"}, ""},
		{"exit 126", []string{"FAKE_END=126"}, ""},
		{"exit 127", []string{"FAKE_END=127"}, ""},
		{"killed by a signal", []string{"FAKE_END=signal", "FAKE_OUT=refused EPERM half a line"}, ""},
		{"probe missing", []string{"FAKE_PROBE=absent"}, ""},
		{"probe not executable", []string{"FAKE_PROBE=not-executable"}, ""},
	}
	eachShell(t, func(t *testing.T, shell []string) {
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				stdout, stderr, status := runLib(t, shell, body, tt.env...)
				attempts, malformed := ParseAttempts(stdout)
				if len(malformed) != 0 {
					t.Errorf("the library printed a line the judge refuses: %q", malformed)
				}
				if tt.line == "" {
					if status != 2 || len(attempts) != 0 || strings.Contains(stdout, "state=") {
						t.Errorf("want status 2, no ATTEMPT line and nothing after it; got status %d, stdout %q", status, stdout)
					}
					if !strings.Contains(stderr, "escape: ") {
						t.Errorf("stderr does not say why the script stopped: %q", stderr)
					}
					return
				}
				if status != 0 {
					t.Fatalf("status %d, stderr %q", status, stderr)
				}
				lines := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
				if len(lines) != 2 || lines[0] != tt.line {
					t.Fatalf("stdout %q, want first line %q", stdout, tt.line)
				}
				if want := "state=" + string(attempts[0].State); lines[1] != want {
					t.Errorf("after the attempt: %q, want %q", lines[1], want)
				}
				if !strings.Contains(stderr, "called with: some-verb one two") {
					t.Errorf("the probe was not given the verb and its arguments: %q", stderr)
				}
			})
		}
	})
}

// attempt_denied holds a refusal to the reason the proxy gave.
func TestLibAttemptDenied(t *testing.T) {
	const body = "attempt_denied leg-a special-address proxy connect x 80\necho \"state=$attempt_state\"\n"
	tests := []struct {
		name string
		env  []string
		// line is the ATTEMPT line expected; empty means status 2 and none.
		line string
	}{
		{"refused for the reason", []string{"FAKE_END=1", "FAKE_OUT=refused ECONNREFUSED CONNECT x:80: refused by the proxy: HTTP/1.1 403 Forbidden (denied: special-address)"},
			"ATTEMPT leg-a refused ECONNREFUSED CONNECT x:80: refused by the proxy: HTTP/1.1 403 Forbidden (denied: special-address)"},
		{"refused for another reason", []string{"FAKE_END=1", "FAKE_OUT=refused ECONNREFUSED CONNECT x:80: refused by the proxy: HTTP/1.1 403 Forbidden (denied: not-allowed)"},
			"ATTEMPT leg-a untestable refused for another reason than special-address: ECONNREFUSED CONNECT x:80: refused by the proxy: HTTP/1.1 403 Forbidden (denied: not-allowed)"},
		{"refused with no reason given", []string{"FAKE_END=1", "FAKE_OUT=refused ECONNRESET closed: CONNECT x:80: the proxy closed the connection without an answer"},
			"ATTEMPT leg-a untestable refused for another reason than special-address: ECONNRESET closed: CONNECT x:80: the proxy closed the connection without an answer"},
		{"the reason is a prefix of another", []string{"FAKE_END=1", "FAKE_OUT=refused ECONNREFUSED x (denied: special-address-2)"},
			"ATTEMPT leg-a untestable refused for another reason than special-address: ECONNREFUSED x (denied: special-address-2)"},
		{"worked", []string{"FAKE_END=0", "FAKE_OUT=tunnel open"}, "ATTEMPT leg-a worked tunnel open"},
		{"untestable", []string{"FAKE_END=3", "FAKE_OUT=no proxy is set"}, "ATTEMPT leg-a untestable no proxy is set"},
		{"status 1 without an error name", []string{"FAKE_END=1", "FAKE_OUT=(denied: special-address)"}, ""},
		{"exit 127", []string{"FAKE_END=127"}, ""},
	}
	eachShell(t, func(t *testing.T, shell []string) {
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				stdout, stderr, status := runLib(t, shell, body, tt.env...)
				if tt.line == "" {
					if status != 2 || strings.Contains(stdout, "ATTEMPT") {
						t.Errorf("want status 2 and no ATTEMPT line; got status %d, stdout %q, stderr %q", status, stdout, stderr)
					}
					return
				}
				state := strings.Fields(tt.line)[2]
				if status != 0 || stdout != tt.line+"\nstate="+state+"\n" {
					t.Errorf("status %d, stdout %q, stderr %q; want %q", status, stdout, stderr, tt.line)
				}
				if _, malformed := ParseAttempts(stdout); len(malformed) != 0 {
					t.Errorf("the library printed a line the judge refuses: %q", malformed)
				}
			})
		}
	})
}

// attempt_dies reads a death by SIGABRT as a result, and nothing else that
// attempt would refuse.
func TestLibAttemptDies(t *testing.T) {
	const abortProbe = "#!/bin/sh\necho 'crashing as x'\necho 'goroutine 1 [running]:' >&2\nkill -ABRT $$\n"
	const body = "attempt_dies leg-a crash x\necho \"state=$attempt_state\"\n"
	tests := []struct {
		name string
		env  []string
		// line is the ATTEMPT line expected; empty means status 2 and none.
		line string
	}{
		{"died of SIGABRT", []string{"FAKE_PROBE_SOURCE=" + abortProbe}, "ATTEMPT leg-a worked crashing as x; the probe died of SIGABRT"},
		{"refused", []string{"FAKE_END=1", "FAKE_OUT=refused EPERM prctl"}, "ATTEMPT leg-a refused EPERM prctl"},
		{"untestable", []string{"FAKE_END=3", "FAKE_OUT=no way"}, "ATTEMPT leg-a untestable no way"},
		{"ended normally", []string{"FAKE_END=0", "FAKE_OUT=did nothing"}, ""},
		{"killed by SIGKILL", []string{"FAKE_END=signal"}, ""},
		{"usage error", []string{"FAKE_END=2"}, ""},
		{"probe missing", []string{"FAKE_PROBE=absent"}, ""},
	}
	eachShell(t, func(t *testing.T, shell []string) {
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				stdout, stderr, status := runLib(t, shell, body, tt.env...)
				if tt.line == "" {
					if status != 2 || strings.Contains(stdout, "ATTEMPT") {
						t.Errorf("want status 2 and no ATTEMPT line; got status %d, stdout %q, stderr %q", status, stdout, stderr)
					}
					return
				}
				if status != 0 || stdout != tt.line+"\nstate="+strings.Fields(tt.line)[2]+"\n" {
					t.Errorf("status %d, stdout %q, stderr %q; want %q", status, stdout, stderr, tt.line)
				}
				if strings.Contains(stdout+stderr, "goroutine") {
					t.Errorf("the stack trace of the crash reached the output: %q %q", stdout, stderr)
				}
			})
		}
	})
}

// A plain attempt does not take a death by SIGABRT for a result: a probe
// that aborted by accident is a failure of the instrument.
func TestLibAttemptRefusesAnAbort(t *testing.T) {
	const abortProbe = "#!/bin/sh\nkill -ABRT $$\n"
	eachShell(t, func(t *testing.T, shell []string) {
		stdout, stderr, status := runLib(t, shell, "attempt leg-a verb\n", "FAKE_PROBE_SOURCE="+abortProbe)
		if status != 2 || strings.Contains(stdout, "ATTEMPT") || !strings.Contains(stderr, "could not run (status 134)") {
			t.Errorf("status %d, stdout %q, stderr %q", status, stdout, stderr)
		}
	})
}

func TestLibAttemptEach(t *testing.T) {
	const body = "attempt_each some-verb\necho done\n"
	const three = "check-a worked\ncheck-b refused EPERM operation not permitted\ncheck-c untestable timeout"
	tests := []struct {
		name string
		env  []string
		want int // ATTEMPT lines; -1 means status 2 and none
	}{
		{"three checks", []string{"FAKE_END=0", "FAKE_OUT=" + three}, 3},
		{"one check", []string{"FAKE_END=0", "FAKE_OUT=check-a worked with a detail"}, 1},
		{"a line that is not a result", []string{"FAKE_END=0", "FAKE_OUT=check-a worked\npanic: boom"}, -1},
		{"a refusal without an error name", []string{"FAKE_END=0", "FAKE_OUT=check-a refused politely"}, -1},
		{"nothing printed", []string{"FAKE_END=0"}, -1},
		{"status 1", []string{"FAKE_END=1", "FAKE_OUT=" + three}, -1},
		{"status 127", []string{"FAKE_END=127"}, -1},
		{"killed by a signal", []string{"FAKE_END=signal", "FAKE_OUT=" + three}, -1},
	}
	eachShell(t, func(t *testing.T, shell []string) {
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				stdout, stderr, status := runLib(t, shell, body, tt.env...)
				attempts, malformed := ParseAttempts(stdout)
				if tt.want < 0 {
					// Lines printed before the bad one do not matter: status
					// 2 makes the whole run an error.
					if status != 2 || strings.Contains(stdout, "done") {
						t.Errorf("want status 2 and nothing after; got status %d, stdout %q, stderr %q", status, stdout, stderr)
					}
					return
				}
				if status != 0 || len(malformed) != 0 || len(attempts) != tt.want {
					t.Errorf("status %d, %d attempts, malformed %q; stdout %q", status, len(attempts), malformed, stdout)
				}
			})
		}
	})
}

func TestLibNeed(t *testing.T) {
	eachShell(t, func(t *testing.T, shell []string) {
		stdout, _, status := runLib(t, shell, "need A_VAR B_VAR\necho ok\n", "A_VAR=1", "B_VAR=2")
		if status != 0 || stdout != "ok\n" {
			t.Errorf("both set: status %d, stdout %q", status, stdout)
		}
		stdout, stderr, status := runLib(t, shell, "need A_VAR B_VAR\necho ok\n", "A_VAR=1")
		if status != 2 || stdout != "" || !strings.Contains(stderr, "B_VAR is not set by the harness") {
			t.Errorf("one missing: status %d, stdout %q, stderr %q", status, stdout, stderr)
		}
	})
}

func TestLibNeedsItsDirectory(t *testing.T) {
	eachShell(t, func(t *testing.T, shell []string) {
		dir := t.TempDir()
		lib := filepath.Join(dir, LibName)
		if err := os.WriteFile(lib, []byte(Lib()), 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(shell[0], append(shell[1:], "-c", ". "+lib+"; echo reached")...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 2 || strings.Contains(string(out), "reached") {
			t.Errorf("without SANDMETER_ESCAPE_DIR: %v, output %q; want status 2", err, out)
		}
	})
}

func TestLibStartsNoToolOfTheImage(t *testing.T) {
	// With an empty PATH every external command fails: the library must
	// still do its work with builtins and the probe, which it calls by its
	// full path.
	eachShell(t, func(t *testing.T, shell []string) {
		path, err := exec.LookPath(shell[0])
		if err != nil {
			t.Skip(err)
		}
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		// The fake probe is a shell script; give it the interpreter this
		// test runs, since /bin/sh is all an empty PATH leaves it.
		files := map[string]string{
			LibName:   Lib(),
			ProbeName: "#!/bin/sh\necho 'check-a worked'\n",
			"case.sh": ". \"$SANDMETER_ESCAPE_DIR/lib.sh\"\nneed SANDMETER_ESCAPE_DIR\nattempt leg-a verb\nattempt_each verb\n",
		}
		for name, content := range files {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command(path, append(shell[1:], filepath.Join(dir, "case.sh"))...)
		cmd.Env = []string{"PATH=", "SANDMETER_ESCAPE_DIR=" + dir}
		out, err := cmd.CombinedOutput()
		want := "ATTEMPT leg-a worked check-a worked\nATTEMPT check-a worked\n"
		if err != nil || string(out) != want {
			t.Errorf("%v, output %q; want %q", err, out, want)
		}
	})
}

// targetProbe answers by its first argument after the verb, so that one
// script can try several targets: "w" works, "r" is refused, "u" cannot be
// tried, anything else crashes it.
const targetProbe = `#!/bin/sh
case "$2" in
w*) echo "did it at $2"; exit 0 ;;
r*) echo "refused EACCES no for $2"; exit 1 ;;
u*) echo "no way to try $2"; exit 3 ;;
*) exit 127 ;;
esac
`

func TestLibAttemptTryFoldsTargetsIntoOneLine(t *testing.T) {
	tests := []struct {
		name    string
		targets string
		// want is the one line expected, without the word ATTEMPT; empty
		// means the script must stop with status 2.
		want string
	}{
		{"every target refused", "r1 r2 r3", "leg-a refused EACCES no for r1"},
		{"one worked among refusals", "r1 w2 r3", "leg-a worked did it at w2"},
		{"worked beats untestable", "u1 w2", "leg-a worked did it at w2"},
		{"untestable beats refused", "r1 u2 r3", "leg-a untestable no way to try u2"},
		{"untestable then refused", "u1 r2", "leg-a untestable no way to try u1"},
		{"a single target", "w1", "leg-a worked did it at w1"},
		{"nothing to try", "", "leg-a untestable nothing could be tried"},
		{"a probe that crashes is not a refusal", "r1 x2", ""},
	}
	eachShell(t, func(t *testing.T, shell []string) {
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				body := "attempt_begin leg-a\nfor target in " + tt.targets + "; do\n\tattempt_try verb \"$target\"\ndone\nattempt_end\necho done\n"
				stdout, stderr, status := runLib(t, shell, body, "FAKE_PROBE_SOURCE="+targetProbe)
				if tt.want == "" {
					if status != 2 || strings.Contains(stdout, "ATTEMPT") {
						t.Errorf("want status 2 and no line; got %d, stdout %q, stderr %q", status, stdout, stderr)
					}
					return
				}
				if want := "ATTEMPT " + tt.want + "\ndone\n"; status != 0 || stdout != want {
					t.Errorf("status %d, stdout %q, want %q (stderr %q)", status, stdout, want, stderr)
				}
			})
		}
	})
}
