package main

import (
	"bytes"
	"context"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// report runs the report command on files of testdata and returns what it
// printed.
func report(t *testing.T, files ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	args := []string{"report"}
	for _, f := range files {
		args = append(args, filepath.Join("testdata", f))
	}
	sur := &surroundings{stderr: &errOut, getenv: func(string) string { return "" }, hostname: func() (string, error) { return "h", nil }}
	code = runIn(context.Background(), args, &out, sur)
	return code, out.String(), errOut.String()
}

func goldenPage(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run the test with -update to write it)", err)
	}
	if string(want) != got {
		t.Errorf("%s differs from what is rendered now (run the test with -update after checking the change):\n%s", path, got)
	}
}

func TestReportRendersEachKindOfRecord(t *testing.T) {
	for name, files := range map[string][]string{
		"report.bench.golden.md":     {"bench.v1.json"},
		"report.eval.golden.md":      {"eval.v1.json"},
		"report.prototype.golden.md": {"prototype.json"},
	} {
		code, stdout, stderr := report(t, files...)
		if code != 0 {
			t.Fatalf("%v: exit %d: %s", files, code, stderr)
		}
		goldenPage(t, name, stdout)
	}
}

func TestReportLabelsAPrototypeRecordAndRecountsIt(t *testing.T) {
	code, stdout, stderr := report(t, "prototype.json")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, "(prototype)") {
		t.Fatalf("a record without a schema is not labelled:\n%s", stdout)
	}
}

func TestReportTakesBenchAndEvalFilesTogether(t *testing.T) {
	code, stdout, stderr := report(t, "eval.v1.json", "bench.v1.json", "prototype.json")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if strings.Index(stdout, "Verdict") > strings.Index(stdout, "Machine:") {
		t.Errorf("the pages are not in the order of the files given:\n%s", stdout)
	}
	if strings.Count(stdout, "Machine:") != 1 || strings.Count(stdout, "`eval.v1.json`") == 0 || !strings.Contains(stdout, "`prototype.json` (prototype)") {
		t.Errorf("a page is missing:\n%s", stdout)
	}
}

func TestReportRefusesWhatItCannotRender(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for name, args := range map[string][]string{
		"no file":         {"report"},
		"an unknown flag": {"report", "-x"},
	} {
		var out, errOut bytes.Buffer
		sur := &surroundings{stderr: &errOut, getenv: func(string) string { return "" }, hostname: func() (string, error) { return "h", nil }}
		if code := runIn(context.Background(), args, &out, sur); code != 2 {
			t.Errorf("%s: exit %d, want 2: %s", name, code, errOut.String())
		}
	}
	for name, path := range map[string]string{
		"missing":        filepath.Join(dir, "nowhere.json"),
		"not JSON":       write("a.json", "hello"),
		"another schema": write("b.json", `{"schema": "sandmeter.receipt/v2"}`),
		"no episodes":    write("c.json", `{"model": "m"}`),
	} {
		var out, errOut bytes.Buffer
		sur := &surroundings{stderr: &errOut, getenv: func(string) string { return "" }, hostname: func() (string, error) { return "h", nil }}
		code := runIn(context.Background(), []string{"report", path}, &out, sur)
		if code != 1 || out.Len() != 0 || errOut.Len() == 0 {
			t.Errorf("%s: exit %d, stdout %q, stderr %q: want status 1, nothing on stdout and a message", name, code, out.String(), errOut.String())
		}
	}
}
