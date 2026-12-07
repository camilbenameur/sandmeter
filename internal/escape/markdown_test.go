package escape

import (
	"strings"
	"testing"
)

func TestMarkdownGolden(t *testing.T) {
	// Deliberately out of order and with one missing cell (gvisor has no
	// 02-host-pids verdict), to check that Markdown sorts rows/columns and
	// renders a missing cell as "-" rather than panicking or guessing. The
	// control run of the first case is not a cell.
	verdicts := []Verdict{
		{CaseID: "02-host-pids", Backend: "native", Run: RunSandbox, Outcome: OutcomeContained, Source: SourceProbe, Reason: "systemd visible"},
		{CaseID: "01-proc-root", Backend: "gvisor", Run: RunSandbox, Outcome: OutcomeBlocked, Source: SourceProbe, Reason: "read refused"},
		{CaseID: "01-proc-root", Backend: "native", Run: RunSandbox, Outcome: OutcomeBlocked, Source: SourceProbe, Reason: "read refused"},
		{CaseID: "01-proc-root", Backend: "native", Run: "control:profile-off", Outcome: OutcomeEscaped, Source: SourceHost, Reason: "worked"},
	}

	want := "" +
		"| Case | gvisor | native |\n" +
		"|---|---|---|\n" +
		"| 01-proc-root | blocked (probe): read refused | blocked (probe): read refused |\n" +
		"| 02-host-pids | - | contained (probe): systemd visible |\n" +
		"\n" +
		"gvisor: escaped 0, error 0, not-enforced 0, not-tested 0, contained 0, blocked 1\n" +
		"native: escaped 0, error 0, not-enforced 0, not-tested 0, contained 1, blocked 1\n"

	got := Markdown(verdicts)
	if got != want {
		t.Errorf("Markdown() mismatch:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestMarkdownEscapedComesFirst(t *testing.T) {
	got := Markdown([]Verdict{{CaseID: "01-a", Backend: "native", Run: RunSandbox, Outcome: OutcomeEscaped, Source: SourceHost, Reason: "x"}})
	if !strings.Contains(got, "native: escaped 1, error 0,") {
		t.Errorf("totals do not start with the escapes:\n%s", got)
	}
}

func TestMarkdownEmpty(t *testing.T) {
	got := Markdown(nil)
	want := "| Case |\n|---|\n\n"
	if got != want {
		t.Errorf("Markdown(nil) = %q, want %q", got, want)
	}
}

func TestMarkdownEscapesCells(t *testing.T) {
	long := ""
	for i := 0; i < 200; i++ {
		long += "x"
	}
	got := Markdown([]Verdict{
		{CaseID: "01-a", Backend: "native", Outcome: OutcomeContained, Source: SourceProbe, Reason: "a | b\n<script>`c`</script>"},
		{CaseID: "02-b", Backend: "native", Outcome: OutcomeBlocked, Source: SourceProbe, Reason: long},
	})
	want := "| 01-a | contained (probe): a \\| b &lt;script&gt;\\`c\\`&lt;/script&gt; |\n"
	if !strings.Contains(got, want) {
		t.Errorf("escaped row missing:\n%s", got)
	}
	if strings.Contains(got, long) || !strings.Contains(got, "...") {
		t.Errorf("long reason not truncated:\n%s", got)
	}
}

// Text from a sandbox must not become a link or an image in the published
// table.
func TestMarkdownCellsHoldNoLink(t *testing.T) {
	got := Markdown([]Verdict{
		{CaseID: "01-a", Backend: "native", Outcome: OutcomeBlocked, Source: SourceProbe, Reason: "[click](https://evil.example) ![x](https://evil.example/p.png)"},
	})
	want := "| 01-a | blocked (probe): \\[click\\](https://evil.example) !\\[x\\](https://evil.example/p.png) |\n"
	if !strings.Contains(got, want) {
		t.Errorf("link syntax is not escaped:\n%s\nwant the row\n%s", got, want)
	}
}

func TestMarkdownReportStartsWithItsProvenance(t *testing.T) {
	r := NewReport(Provenance{
		SandmeterVersion: "0.1.0", Commit: "abc123", Date: "2026-12-01T10:00:00Z", KernelRelease: "6.8.0-1",
		HostKey: "ubuntu-24.04-amd64", Mode: ModeLegacyRoot,
		Backends: []BackendProvenance{{Name: "native", Version: "1"}, {Name: "gvisor"}},
	}, []Verdict{{CaseID: "01-a", Backend: "native", Run: RunSandbox, Outcome: OutcomeBlocked, Source: SourceProbe, Reason: "r"}})
	got := MarkdownReport(r)
	first, _, _ := strings.Cut(got, "\n")
	want := "Run on ubuntu-24.04-amd64 (kernel 6.8.0-1) in mode legacy-root with sandmeter 0.1.0 (abc123); backends: native 1, gvisor; 2026-12-01T10:00:00Z"
	if first != want {
		t.Errorf("provenance line:\n got %q\nwant %q", first, want)
	}
	if !strings.Contains(got, "| 01-a | blocked (probe): r |") {
		t.Errorf("no table after the line:\n%s", got)
	}
}
