package escape

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestPublishedResults holds the published table to the vocabulary of the
// judge, with the source of every row, and the counts of the README to those
// of the table.
func TestPublishedResults(t *testing.T) {
	doc, err := os.ReadFile("../../docs/escape.md")
	if err != nil {
		t.Fatal(err)
	}
	cell := regexp.MustCompile(`^(\S+) \((host|probe)\)(:|$)`)
	rows := 0
	for _, line := range strings.Split(string(doc), "\n") {
		if !strings.HasPrefix(line, "| 0") && !strings.HasPrefix(line, "| 1") {
			continue
		}
		rows++
		cells := strings.Split(line, " | ")
		for _, c := range cells[1:] {
			m := cell.FindStringSubmatch(c)
			if m == nil || !Outcome(m[1]).Valid() {
				t.Errorf("a cell without an outcome of the vocabulary and its source: %s", c)
			}
		}
	}
	if rows != 15 {
		t.Errorf("the table has %d rows, want 15", rows)
	}

	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	totals := regexp.MustCompile(`(?m)^(gvisor|native): (escaped .+)$`)
	counts := map[string]map[string]string{}
	for _, m := range totals.FindAllStringSubmatch(string(doc), -1) {
		counts[m[1]] = map[string]string{}
		for _, part := range strings.Split(m[2], ", ") {
			outcome, n, _ := strings.Cut(part, " ")
			counts[m[1]][outcome] = n
		}
	}
	if len(counts) != 2 {
		t.Fatalf("docs/escape.md has the totals of %d backends, want 2", len(counts))
	}
	for _, o := range Outcomes {
		want := "| `" + string(o) + "` | " + counts["native"][string(o)] + " | " + counts["gvisor"][string(o)] + " |"
		if !strings.Contains(string(readme), want) {
			t.Errorf("the README lacks the row %q", want)
		}
	}
}

// TestPublishedTimeoutsAreNamed: a refusal by ETIMEDOUT is silence, not an
// answer of the kernel, and what silence is worth depends on what else is
// known of the destination. The document has to say it for every blocked row
// that rests on one.
func TestPublishedTimeoutsAreNamed(t *testing.T) {
	doc, err := os.ReadFile("../../docs/escape.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, _ := strings.Cut(string(doc), "\n## Rows that rest on a timeout\n")
	section, _, _ = strings.Cut(section, "\n## ")
	rows := 0
	for _, line := range strings.Split(string(doc), "\n") {
		cells := strings.Split(strings.Trim(line, "| "), " | ")
		timeout := false
		for _, c := range cells[1:] {
			timeout = timeout || strings.HasPrefix(c, "blocked") && strings.Contains(c, "refused ETIMEDOUT")
		}
		if !timeout {
			continue
		}
		rows++
		if !strings.Contains(section, "`"+cells[0]+"`") {
			t.Errorf("no word on the timeout that %s rests on", cells[0])
		}
	}
	if rows == 0 {
		t.Error("no row of the table rests on a timeout: this test reads the table wrongly, or the section can go")
	}
}
