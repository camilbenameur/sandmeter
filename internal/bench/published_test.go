package bench

import (
	"os"
	"strings"
	"testing"
)

// TestPublishedResults holds the benchmark table of the README to the table
// it is taken from, and keeps out of it the two columns that time something
// else besides what they are named after: docs/bench.md says what.
func TestPublishedResults(t *testing.T) {
	readme := publishedTable(t, "../../README.md")
	for _, column := range []string{"CPU loop", "Concurrent"} {
		if strings.Contains(readme[0], column) {
			t.Errorf("the README publishes the column %q: %s", column, readme[0])
		}
	}

	rows := map[string]string{}
	for _, row := range publishedTable(t, "../../docs/bench.md")[2:] {
		name, _, _ := strings.Cut(strings.Trim(row, "| "), " ")
		rows[name] = row
	}
	if len(readme) != 4 || len(rows) != 2 {
		t.Fatalf("the README has %d lines of table and docs/bench.md %d backends, want 4 and 2", len(readme), len(rows))
	}
	for _, row := range readme[2:] {
		cells := strings.Split(strings.Trim(row, "| "), " | ")
		for _, cell := range cells[1:] {
			for _, figure := range strings.Split(cell, " / ") {
				if !strings.Contains(rows[cells[0]], "| "+figure+" |") {
					t.Errorf("%s: the README says %s, which docs/bench.md does not have", cells[0], figure)
				}
			}
		}
	}
}

// publishedTable returns the lines of the first table of a document whose
// header starts with the backend and a start time.
func publishedTable(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var table []string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "| Backend | Start") || len(table) > 0 && strings.HasPrefix(line, "|") {
			table = append(table, line)
		} else if len(table) > 0 {
			break
		}
	}
	if len(table) < 3 {
		t.Fatalf("%s has no table of start times", path)
	}
	return table
}
