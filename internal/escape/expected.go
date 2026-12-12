package escape

import (
	"fmt"
	"sort"
	"strings"
)

// ExpectedSchema names the format of an expectation file.
const ExpectedSchema = "sandmeter.escape-expected/v1"

// AnyHost is the key of the rows that hold on every host unless the host's
// own key says otherwise.
const AnyHost = "*"

// Expected says which outcome each run of the suite is expected to have, per
// kind of host. It is committed, and CI compares every report with it: a row
// that changed, appeared or vanished is a deviation somebody must explain,
// and an escape is never expected.
type Expected struct {
	Schema string `json:"schema"`
	// Hosts maps a host key (see HostKey), or AnyHost, to its rows.
	Hosts map[string][]Expectation `json:"hosts"`
}

// Expectation is the expected outcome of one run of one case.
type Expectation struct {
	// Mode is how the suite was started: one of Modes.
	Mode    string  `json:"mode"`
	Backend string  `json:"backend"`
	Run     string  `json:"run"`
	Case    string  `json:"case"`
	Outcome Outcome `json:"outcome"`
	Source  Source  `json:"source"`
}

// key identifies the run a row is about.
func (e Expectation) key() [4]string { return [4]string{e.Mode, e.Backend, e.Run, e.Case} }

// ParseExpected reads an expectation file and refuses what it does not know,
// and what it must never say: that a run of the sandbox is expected to
// escape.
func ParseExpected(data []byte) (Expected, error) {
	var x Expected
	if err := decodeStrict(data, &x); err != nil {
		return Expected{}, fmt.Errorf("expectation file: %w", err)
	}
	if x.Schema != ExpectedSchema {
		return Expected{}, fmt.Errorf("expectation file: schema is %q, want %q", x.Schema, ExpectedSchema)
	}
	for host, rows := range x.Hosts {
		seen := map[[4]string]bool{}
		for i, row := range rows {
			where := fmt.Sprintf("expectation file: host %q, row %d (%s)", host, i+1, row.Case)
			switch {
			case host == "":
				return Expected{}, fmt.Errorf("expectation file: a host key is empty")
			case !contains(Modes, row.Mode):
				return Expected{}, fmt.Errorf("%s: mode %q is not one of %s", where, row.Mode, strings.Join(Modes, ", "))
			case row.Case == "" || !backendID.MatchString(row.Backend):
				return Expected{}, fmt.Errorf("%s: a row needs a case and a backend", where)
			case !runName.MatchString(row.Run):
				return Expected{}, fmt.Errorf("%s: run %q is not sandbox, baseline or control:<name>", where, row.Run)
			case !row.Outcome.Valid():
				return Expected{}, fmt.Errorf("%s: outcome %q is not one of the outcomes", where, row.Outcome)
			case !row.Source.Valid():
				return Expected{}, fmt.Errorf("%s: source %q is not host or probe", where, row.Source)
			case row.Outcome == OutcomeEscaped && row.Run == RunSandbox:
				// A sandbox that is expected to be escaped is a sandbox
				// that is published as broken: that is not a thing a file
				// may bless.
				return Expected{}, fmt.Errorf("%s: a run of the sandbox cannot be expected to escape; fix the isolation or leave the case out of the suite", where)
			case seen[row.key()]:
				return Expected{}, fmt.Errorf("%s: this run is listed twice", where)
			}
			seen[row.key()] = true
		}
	}
	return x, nil
}

// For returns the rows that apply to a host: those under AnyHost, with the
// rows under the host's own key replacing those about the same run.
func (x Expected) For(hostKey string) []Expectation {
	merged := map[[4]string]Expectation{}
	for _, row := range x.Hosts[AnyHost] {
		merged[row.key()] = row
	}
	for _, row := range x.Hosts[hostKey] {
		merged[row.key()] = row
	}
	rows := make([]Expectation, 0, len(merged))
	for _, row := range merged {
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i].key(), rows[j].key()
		for k := range a {
			if a[k] != b[k] {
				return a[k] < b[k]
			}
		}
		return false
	})
	return rows
}

// Deviation is one way a report differs from what was expected.
type Deviation struct {
	Case    string `json:"case"`
	Backend string `json:"backend"`
	Run     string `json:"run"`
	// Message says what is different, as one sentence.
	Message string `json:"message"`
}

// String formats the deviation as one line.
func (d Deviation) String() string {
	return fmt.Sprintf("%s on %s (%s): %s", d.Case, d.Backend, d.Run, d.Message)
}

// Compare lists how a report deviates from the expectation. There is a
// deviation for:
//
//   - a run with no row for the host (neither under its key nor under
//     AnyHost);
//   - a run whose outcome or source differs from its row;
//   - a row, of the report's mode and of a backend the report says it ran
//     (in its provenance or in one of its runs), with no run in the report:
//     a backend that vanished altogether leaves its rows without a run, and
//     must not read as a backend that was never asked for (rows of other
//     modes and of backends the report does not name are not about it);
//   - any run of the sandbox that escaped or ended in error, whatever the
//     file says: an escape is never expected, and an error means the
//     instrument failed and the row says nothing.
//
// The list is in the order of the report's runs, then of the missing rows.
func Compare(r Report, x Expected) []Deviation {
	var out []Deviation
	rows := x.For(r.Provenance.HostKey)
	byRun := map[[4]string]Expectation{}
	for _, row := range rows {
		byRun[row.key()] = row
	}
	hasRows := len(rows) > 0
	backends := map[string]bool{}
	for _, b := range r.Provenance.Backends {
		backends[b.Name] = true
	}
	ran := map[[4]string]bool{}
	for _, v := range r.Runs {
		backends[v.Backend] = true
		key := [4]string{r.Provenance.Mode, v.Backend, v.Run, v.CaseID}
		ran[key] = true
		dev := func(format string, args ...any) {
			out = append(out, Deviation{Case: v.CaseID, Backend: v.Backend, Run: v.Run, Message: fmt.Sprintf(format, args...)})
		}
		if v.Run == RunSandbox && (v.Outcome == OutcomeEscaped || v.Outcome == OutcomeError) {
			dev("%s: %s", v.Outcome, v.Reason)
			continue
		}
		row, ok := byRun[key]
		switch {
		case !ok && !hasRows:
			dev("the expectation file has no rows for host %q or for %q", r.Provenance.HostKey, AnyHost)
		case !ok:
			dev("not in the expectation file for host %q (got %s from %s)", r.Provenance.HostKey, v.Outcome, v.Source)
		case row.Outcome != v.Outcome:
			dev("expected %s, got %s: %s", row.Outcome, v.Outcome, v.Reason)
		case row.Source != v.Source:
			dev("expected %s from the %s, got it from the %s", row.Outcome, row.Source, v.Source)
		}
	}
	for _, row := range rows {
		if row.Mode != r.Provenance.Mode || !backends[row.Backend] || ran[row.key()] {
			continue
		}
		out = append(out, Deviation{Case: row.Case, Backend: row.Backend, Run: row.Run,
			Message: fmt.Sprintf("expected %s, but the report has no such run", row.Outcome)})
	}
	return out
}
