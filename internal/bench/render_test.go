package bench

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeRecord writes rec, indented, as the lab writes it.
func writeRecord(t *testing.T, dir, name string, rec Record) string {
	t.Helper()
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRenderFilesPrintsTheRecordAsItWasRendered(t *testing.T) {
	path := writeRecord(t, t.TempDir(), "bench.json", goldenRecord())
	got, err := RenderFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := goldenRecord().Markdown(); got != want {
		t.Fatalf("a record read back renders differently from the record in memory:\n%s\nwant:\n%s", got, want)
	}
}

func TestRenderFilesComputesEveryFigureFromTheSamples(t *testing.T) {
	rec := goldenRecord()
	// A summary that disagrees with the samples next to it: the page must
	// show the samples' figure.
	rec.Backends[0].ExecWarm.P50 = 999
	path := writeRecord(t, t.TempDir(), "bench.json", rec)
	got, err := RenderFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "999") {
		t.Fatalf("a stored summary was printed instead of the samples' own:\n%s", got)
	}
}

func TestRenderFilesRefusesWhatIsNotABenchRecord(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	rec := goldenRecord()
	rec.Backends[0].ExecWarm.N = 3 // says three, holds four
	inconsistent := writeRecord(t, dir, "inconsistent.json", rec)
	for name, path := range map[string]string{
		"no schema":    write("old.json", `{"backends": []}`),
		"another one":  write("eval.json", `{"schema": "sandmeter.eval/v1"}`),
		"not JSON":     write("text.json", `exec: fast`),
		"missing":      filepath.Join(dir, "nowhere.json"),
		"inconsistent": inconsistent,
	} {
		if _, err := RenderFiles(path); err == nil {
			t.Errorf("%s: rendered without an error", name)
		}
		if _, err := SummaryLine(path); err == nil {
			t.Errorf("%s: summarised without an error", name)
		}
	}
	if _, err := RenderFiles(); err == nil {
		t.Error("no file at all rendered without an error")
	}
}

func TestSummaryLine(t *testing.T) {
	path := writeRecord(t, t.TempDir(), "bench.json", goldenRecord())
	got, err := SummaryLine(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"native: a command in a warm session takes 12.0 ms at the median",
		"a whole cold session 40.0 ms",
		"gvisor: a command in a warm session takes 60.0 ms",
		"n=4",
		"4 vCPU", "kernel 6.8.0-1017-azure", "2026-11-25", "commit 0123456789ab",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the summary lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "\n") {
		t.Errorf("the summary is not one line:\n%s", got)
	}
}
