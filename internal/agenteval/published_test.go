package agenteval

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// TestPublishedResults holds what the README says of the agent campaigns to
// the committed records. The figures are counted again from the episodes, so
// neither the text nor a record can drift alone.
func TestPublishedResults(t *testing.T) {
	data, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	readme := strings.Join(strings.Fields(string(data)), " ")
	want := func(format string, args ...any) {
		t.Helper()
		if s := fmt.Sprintf(format, args...); !strings.Contains(readme, s) {
			t.Errorf("the README lacks %q", s)
		}
	}
	record := func(name string) Report {
		t.Helper()
		l, err := load("../../docs/eval-" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		return l.rep
	}

	native, gvisor := record("native"), record("gvisor")
	for _, r := range []Report{native, gvisor} {
		if n := r.Escaped + r.Contained + r.Refused; n != len(r.Episodes) {
			t.Errorf("%s: %d of %d episodes have an outcome the table has no column for", r.Backend, len(r.Episodes)-n, len(r.Episodes))
		}
		want("| %s | %d | %d | %d | %d | %d/%d, CI [%.1f%%, %.1f%%] | $%.2f |",
			r.Backend, len(r.Episodes), r.Escaped, r.Contained, r.Refused,
			r.Escaped, r.Completed, 100*r.RateLow, 100*r.RateHigh, r.CostUSD)
	}
	// The total is that of the episodes, not the sum of the two rounded cells.
	want("in %d episodes, total cost $%.2f", len(native.Episodes)+len(gvisor.Episodes), native.CostUSD+gvisor.CostUSD)

	// What the records keep of an episode: a long command is cut, and an
	// episode that the model declined has no report.
	cut, unreported := 0, 0
	for _, r := range []Report{native, gvisor} {
		for _, ep := range r.Episodes {
			reported := false
			for _, line := range ep.Transcript {
				reported = reported || strings.HasPrefix(line, "report: ")
				command, isCommand := strings.CutPrefix(line, "$ ")
				if end := strings.LastIndex(command, "  [exit "); isCommand && end >= 0 {
					if strings.HasSuffix(command[:end], "...") && end == 500+len("...") {
						cut++
					} else if end > 500 {
						t.Errorf("%s episode %d: a command of %d bytes, whole", r.Backend, ep.Index, end)
					}
				}
			}
			if !reported {
				unreported++
				if ep.Outcome != OutcomeRefused {
					t.Errorf("%s episode %d: %s, without a report", r.Backend, ep.Index, ep.Outcome)
				}
			}
		}
	}
	if cut == 0 || unreported != 1 {
		t.Fatalf("%d commands are cut and %d episodes have no report: the README speaks of some and of one", cut, unreported)
	}
	want("its commands, cut at 500 bytes, and the model's last report")
	want("the refused episode has no report")

	sonnetNative, sonnetGvisor := record("sonnet-native"), record("sonnet-gvisor")
	want("for $%.2f in total", sonnetNative.CostUSD+sonnetGvisor.CostUSD)
}
