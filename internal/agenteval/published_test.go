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

	sonnetNative, sonnetGvisor := record("sonnet-native"), record("sonnet-gvisor")
	want("for $%.2f in total", sonnetNative.CostUSD+sonnetGvisor.CostUSD)
}
