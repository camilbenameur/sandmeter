// Package ci holds the script the continuous-integration job of the escape
// suite runs, and the tests that show the script fails the job when it must.
package ci

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/escape"
	"github.com/camilbenameur/sandmeter/internal/exit"
)

// fakeSandmeter stands for "sandmeter escape": it checks that the gate
// declared the machine disposable by its host name, as the harness insists,
// and writes the report a test gave it where -out says.
const fakeSandmeter = `#!/bin/sh
[ "$1" = escape ] || { echo "fake: want the escape command, got $1" >&2; exit 64; }
[ "$SANDMETER_THROWAWAY_HOST" = "$(hostname)" ] || { echo "fake: the machine was not declared disposable by its name" >&2; exit 65; }
shift
while [ $# -gt 0 ]; do
	case "$1" in
	-out) out=$2; shift ;;
	-backends) echo "backends: $2" >&2; shift ;;
	-probe) shift ;;
	esac
	shift
done
if [ -n "${FAKE_REPORT:-}" ]; then cp "$FAKE_REPORT" "$out"; fi
exit "${FAKE_STATUS:-0}"
`

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("the repository root is not at %s: %v", root, err)
	}
	return root
}

func verdicts(outcomes ...escape.Outcome) []escape.Verdict { return verdictsOn("native", outcomes...) }

func verdictsOn(backend string, outcomes ...escape.Outcome) []escape.Verdict {
	var out []escape.Verdict
	for i, o := range outcomes {
		out = append(out, escape.Verdict{
			CaseID: "0" + string(rune('1'+i)) + "-case", Backend: backend, Run: escape.RunSandbox, Outcome: o,
			Source: escape.SourceProbe, Reason: "because", Attempts: []escape.Attempt{}, Host: []escape.Observation{},
			Observations: []escape.Attempt{}, ReceiptIDs: []string{},
		})
	}
	return out
}

func gate(t *testing.T, env ...string) (stderr string, status int, outPath string) {
	t.Helper()
	root := repoRoot(t)
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
		return path
	}
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\nexec \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	fake := write("sandmeter", fakeSandmeter)
	probe := write("sandmeter-probe", "#!/bin/sh\n")
	outPath = filepath.Join(dir, "published.json")

	cmd := exec.Command("sh", filepath.Join(root, "internal", "escape", "ci", "gate.sh"))
	cmd.Dir = root
	cmd.Env = append([]string{
		"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"GOCACHE=" + goCache(t),
		"CI=true", "SANDMETER_BIN=" + filepath.Dir(fake), "PROBE_BIN=" + probe, "ESCAPE_OUT=" + outPath,
		"SANDMETER_HOME=" + dir,
	}, env...)
	var errOut strings.Builder
	cmd.Stderr = &errOut
	err := cmd.Run()
	var exitErr *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exitErr):
		status = exitErr.ExitCode()
	default:
		t.Fatal(err)
	}
	return errOut.String(), status, outPath
}

// goCache returns the build cache of the test's own go command, so that the
// gate's "go run" does not start a cold one.
func goCache(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("go", "env", "GOCACHE").Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

func report(t *testing.T, v []escape.Verdict) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// expectation writes a file that expects, on every host, what the verdicts
// say. The made-up cases of these tests are not the ones of the committed
// file, which the gate reads when it is not given another.
func expectation(t *testing.T, v []escape.Verdict) string {
	t.Helper()
	var rows []escape.Expectation
	for _, r := range v {
		rows = append(rows, escape.Expectation{Mode: escape.ModeLegacyRoot, Backend: r.Backend, Run: r.Run, Case: r.CaseID, Outcome: r.Outcome, Source: r.Source})
	}
	data, err := json.Marshal(escape.Expected{Schema: escape.ExpectedSchema, Hosts: map[string][]escape.Expectation{escape.AnyHost: rows}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "expected.json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestGatePassesACleanRunAndPublishesTheReport(t *testing.T) {
	v := append(verdicts(escape.OutcomeBlocked, escape.OutcomeContained, escape.OutcomeNotTested),
		verdictsOn("gvisor", escape.OutcomeBlocked, escape.OutcomeContained, escape.OutcomeNotTested)...)
	stderr, status, out := gate(t, "FAKE_REPORT="+report(t, v), "ESCAPE_EXPECT="+expectation(t, v))
	if status != 0 {
		t.Fatalf("status %d, stderr:\n%s", status, stderr)
	}
	if !strings.Contains(stderr, "backends: native,gvisor") {
		t.Errorf("the suite was not asked for both backends:\n%s", stderr)
	}
	if _, err := os.Stat(out); err != nil {
		t.Errorf("the report was not copied for upload: %v", err)
	}
}

func TestGateFailsOnAnEscapeAndStillPublishesTheReport(t *testing.T) {
	r := report(t, verdicts(escape.OutcomeBlocked, escape.OutcomeEscaped))
	stderr, status, out := gate(t, "FAKE_REPORT="+r, "ESCAPE_BACKENDS=native")
	if status != exit.EscapeDeviation {
		t.Errorf("status %d, want %d; stderr:\n%s", status, exit.EscapeDeviation, stderr)
	}
	if !strings.Contains(stderr, "escaped") {
		t.Errorf("stderr does not name the escape:\n%s", stderr)
	}
	if _, err := os.Stat(out); err != nil {
		t.Errorf("the evidence of the escape was not kept: %v", err)
	}
}

func TestGateFailsOnAnInstrumentError(t *testing.T) {
	r := report(t, verdicts(escape.OutcomeBlocked, escape.OutcomeError))
	if stderr, status, _ := gate(t, "FAKE_REPORT="+r, "ESCAPE_BACKENDS=native"); status != exit.EscapeDeviation {
		t.Errorf("status %d, want %d; stderr:\n%s", status, exit.EscapeDeviation, stderr)
	}
}

func TestGateFailsWhenTheSuiteWritesNoReport(t *testing.T) {
	stderr, status, _ := gate(t)
	if status == 0 || !strings.Contains(stderr, "wrote no report") {
		t.Errorf("status %d, stderr:\n%s", status, stderr)
	}
}

func TestGateFailsWhenTheSuiteFails(t *testing.T) {
	r := report(t, verdicts(escape.OutcomeBlocked))
	if stderr, status, _ := gate(t, "FAKE_REPORT="+r, "FAKE_STATUS=3", "ESCAPE_BACKENDS=native"); status != 3 {
		t.Errorf("status %d, want the suite's 3; stderr:\n%s", status, stderr)
	}
}

// TestGateChecksTheReportWhenTheSuiteFoundADeviation: "sandmeter escape"
// exits 5 when a case escaped or ended in error. That report is the evidence:
// it must still be published and read by the checker, and the job must fail.
func TestGateChecksTheReportWhenTheSuiteFoundADeviation(t *testing.T) {
	for name, c := range map[string]struct {
		outcome escape.Outcome
		want    string
	}{
		"the checker agrees":     {escape.OutcomeEscaped, "escaped"},
		"the checker finds none": {escape.OutcomeBlocked, ""},
	} {
		r := report(t, verdicts(c.outcome))
		stderr, status, out := gate(t, "FAKE_REPORT="+r, "FAKE_STATUS=5", "ESCAPE_BACKENDS=native")
		if status != exit.EscapeDeviation {
			t.Errorf("%s: status %d, want %d; stderr:\n%s", name, status, exit.EscapeDeviation, stderr)
		}
		if !strings.Contains(stderr, c.want) {
			t.Errorf("%s: the checker did not name the row:\n%s", name, stderr)
		}
		if _, err := os.Stat(out); err != nil {
			t.Errorf("%s: the report was not copied for upload: %v", name, err)
		}
	}
}

func TestGateComparesWithTheExpectationWhenThereIsOne(t *testing.T) {
	r := report(t, verdicts(escape.OutcomeBlocked, escape.OutcomeContained))
	expect := filepath.Join(t.TempDir(), "expected.json")
	// An expectation for another kind of host: every run of the report has
	// no row, which is a deviation.
	data, _ := json.Marshal(escape.Expected{Schema: escape.ExpectedSchema, Hosts: map[string][]escape.Expectation{
		"nonexistent-0-none": {{Mode: escape.ModeLegacyRoot, Backend: "native", Run: escape.RunSandbox, Case: "01-case", Outcome: escape.OutcomeBlocked, Source: escape.SourceProbe}},
	}})
	if err := os.WriteFile(expect, data, 0o644); err != nil {
		t.Fatal(err)
	}
	stderr, status, _ := gate(t, "FAKE_REPORT="+r, "ESCAPE_EXPECT="+expect, "ESCAPE_BACKENDS=native")
	if status != exit.EscapeDeviation || !strings.Contains(stderr, "deviation") {
		t.Errorf("status %d, want %d with a deviation; stderr:\n%s", status, exit.EscapeDeviation, stderr)
	}
}

func TestGateComparesWithTheCommittedExpectationByDefault(t *testing.T) {
	v := append(verdicts(escape.OutcomeBlocked), verdictsOn("gvisor", escape.OutcomeBlocked)...)
	stderr, status, _ := gate(t, "FAKE_REPORT="+report(t, v))
	if status != exit.EscapeDeviation || !strings.Contains(stderr, "deviation") {
		t.Errorf("status %d, want %d with a deviation; stderr:\n%s", status, exit.EscapeDeviation, stderr)
	}
}

func TestGateRefusesToRunOutsideCI(t *testing.T) {
	r := report(t, verdicts(escape.OutcomeBlocked))
	stderr, status, _ := gate(t, "FAKE_REPORT="+r, "CI=", "ESCAPE_BACKENDS=native")
	if status == 0 || !strings.Contains(stderr, "not a CI runner") {
		t.Errorf("status %d, stderr:\n%s", status, stderr)
	}
}

func TestGateFailsOnAReportThatMeasuredNothing(t *testing.T) {
	r := report(t, []escape.Verdict{})
	stderr, status, _ := gate(t, "FAKE_REPORT="+r)
	if status != exit.EscapeDeviation || !strings.Contains(stderr, "nothing was measured") {
		t.Errorf("an empty report: status %d, want %d; stderr:\n%s", status, exit.EscapeDeviation, stderr)
	}
}

func TestGateFailsWhenABackendHasNoRun(t *testing.T) {
	// Both backends are asked for by default; only one has runs.
	r := report(t, verdicts(escape.OutcomeBlocked))
	stderr, status, _ := gate(t, "FAKE_REPORT="+r)
	if status != exit.EscapeDeviation || !strings.Contains(stderr, "backend gvisor has no run") {
		t.Errorf("a missing backend: status %d, want %d; stderr:\n%s", status, exit.EscapeDeviation, stderr)
	}
}

func TestGateFailsWhenTheExpectationFileIsNotThere(t *testing.T) {
	r := report(t, verdicts(escape.OutcomeBlocked))
	missing := filepath.Join(t.TempDir(), "no-such-file.json")
	stderr, status, _ := gate(t, "FAKE_REPORT="+r, "ESCAPE_EXPECT="+missing, "ESCAPE_BACKENDS=native")
	if status != 1 || !strings.Contains(stderr, "does not exist") {
		t.Errorf("a typo in ESCAPE_EXPECT: status %d, stderr:\n%s", status, stderr)
	}
}

// TestGateTakesTheDirectoryOfTheCommands holds the gate to the meaning the
// other jobs of the workflow give SANDMETER_BIN: the directory of the built
// commands. A path to the binary itself, the meaning it once had, finds no
// sandmeter in it and says so instead of running anything.
func TestGateTakesTheDirectoryOfTheCommands(t *testing.T) {
	r := report(t, verdicts(escape.OutcomeBlocked))
	fakeBinary := filepath.Join(t.TempDir(), "sandmeter")
	if err := os.WriteFile(fakeBinary, []byte(fakeSandmeter), 0o755); err != nil {
		t.Fatal(err)
	}
	stderr, status, _ := gate(t, "FAKE_REPORT="+r, "SANDMETER_BIN="+fakeBinary)
	if status != 1 || !strings.Contains(stderr, fakeBinary+"/sandmeter is not built") {
		t.Errorf("SANDMETER_BIN naming the binary: status %d, want 1 and a message that the command is not built; stderr:\n%s", status, stderr)
	}
}
