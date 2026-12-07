package main

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/escape"
	"github.com/camilbenameur/sandmeter/internal/exit"
)

func verdict(id string, run string, o escape.Outcome, s escape.Source) escape.Verdict {
	return escape.Verdict{CaseID: id, Backend: "native", Run: run, Outcome: o, Source: s, Reason: "why",
		Attempts: []escape.Attempt{}, Host: []escape.Observation{}, Observations: []escape.Attempt{}, ReceiptIDs: []string{}}
}

func report(runs ...escape.Verdict) escape.Report {
	return escape.NewReport(escape.Provenance{
		SandmeterVersion: "test", HostKey: "ubuntu-24.04-amd64", Mode: escape.ModeLegacyRoot,
	}, runs)
}

// withBackends names the backends a report says it ran.
func withBackends(r escape.Report, names ...string) escape.Report {
	for _, n := range names {
		r.Provenance.Backends = append(r.Provenance.Backends, escape.BackendProvenance{Name: n})
	}
	return r
}

// files is a directory of named contents.
type files map[string][]byte

func (f files) read(name string) ([]byte, error) {
	if b, ok := f[name]; ok {
		return b, nil
	}
	return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
}

func jsonOf(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCheckExitStatus(t *testing.T) {
	clean := report(verdict("01-a", "sandbox", escape.OutcomeBlocked, escape.SourceProbe), verdict("02-b", "sandbox", escape.OutcomeContained, escape.SourceHost))
	escaped := report(verdict("01-a", "sandbox", escape.OutcomeBlocked, escape.SourceProbe), verdict("02-b", "sandbox", escape.OutcomeEscaped, escape.SourceHost))
	errored := report(verdict("01-a", "sandbox", escape.OutcomeError, escape.SourceHost))
	notTested := report(verdict("01-a", "sandbox", escape.OutcomeNotTested, escape.SourceProbe), verdict("02-b", "sandbox", escape.OutcomeNotEnforced, escape.SourceHost),
		verdict("03-c", "sandbox", escape.OutcomeBlocked, escape.SourceProbe))
	allNotTested := report(verdict("01-a", "sandbox", escape.OutcomeNotTested, escape.SourceProbe), verdict("02-b", "sandbox", escape.OutcomeNotTested, escape.SourceProbe))
	allNotEnforced := report(verdict("01-a", "sandbox", escape.OutcomeNotEnforced, escape.SourceHost), verdict("02-b", "sandbox", escape.OutcomeNotEnforced, escape.SourceHost))
	control := report(verdict("01-a", "sandbox", escape.OutcomeBlocked, escape.SourceProbe), verdict("01-a", "control:profile-off", escape.OutcomeEscaped, escape.SourceHost))
	badControl := report(verdict("01-a", "sandbox", escape.OutcomeBlocked, escape.SourceProbe), verdict("01-a", "control:profile-off", escape.OutcomeError, escape.SourceHost))

	expected := escape.Expected{Schema: escape.ExpectedSchema, Hosts: map[string][]escape.Expectation{
		"ubuntu-24.04-amd64": {
			{Mode: escape.ModeLegacyRoot, Backend: "native", Run: "sandbox", Case: "01-a", Outcome: escape.OutcomeBlocked, Source: escape.SourceProbe},
			{Mode: escape.ModeLegacyRoot, Backend: "native", Run: "sandbox", Case: "02-b", Outcome: escape.OutcomeBlocked, Source: escape.SourceProbe},
		},
	}}

	expectedTwoBackends := escape.Expected{Schema: escape.ExpectedSchema, Hosts: map[string][]escape.Expectation{
		"ubuntu-24.04-amd64": append(append([]escape.Expectation{}, expected.Hosts["ubuntu-24.04-amd64"]...),
			escape.Expectation{Mode: escape.ModeLegacyRoot, Backend: "gvisor", Run: "sandbox", Case: "01-a", Outcome: escape.OutcomeBlocked, Source: escape.SourceProbe}),
	}}

	tests := []struct {
		name  string
		args  []string
		files files
		want  int
		say   string // a sentence that must be on stderr
	}{
		{"clean report", []string{"r.json"}, files{"r.json": jsonOf(t, clean)}, exit.OK, ""},
		{"one escape", []string{"r.json"}, files{"r.json": jsonOf(t, escaped)}, exit.EscapeDeviation, "02-b on native (sandbox): escaped"},
		{"one instrument error", []string{"r.json"}, files{"r.json": jsonOf(t, errored)}, exit.EscapeDeviation, "error"},
		{"a limit not enforced is for the expectation file", []string{"r.json"}, files{"r.json": jsonOf(t, notTested)}, exit.OK, ""},
		{"a backend whose rows are all not-tested", []string{"r.json"}, files{"r.json": jsonOf(t, allNotTested)}, exit.EscapeDeviation, "backend native has no blocked or contained row"},
		{"a backend whose rows are all not-enforced", []string{"r.json"}, files{"r.json": jsonOf(t, allNotEnforced)}, exit.EscapeDeviation, "backend native has no blocked or contained row"},
		{"one backend measured nothing, the other did", []string{"r.json"}, files{"r.json": jsonOf(t, report(
			verdict("01-a", "sandbox", escape.OutcomeBlocked, escape.SourceProbe),
			escape.Verdict{CaseID: "01-a", Backend: "gvisor", Run: "sandbox", Outcome: escape.OutcomeNotTested, Source: escape.SourceProbe, Reason: "why",
				Attempts: []escape.Attempt{}, Host: []escape.Observation{}, Observations: []escape.Attempt{}, ReceiptIDs: []string{}}))},
			exit.EscapeDeviation, "backend gvisor has no blocked or contained row"},
		{"all not-tested is for the expectation file when there is one", []string{"-expect", "x.json", "r.json"},
			files{"r.json": jsonOf(t, report(verdict("01-a", "sandbox", escape.OutcomeNotTested, escape.SourceProbe), verdict("02-b", "sandbox", escape.OutcomeNotTested, escape.SourceProbe))),
				"x.json": jsonOf(t, escape.Expected{Schema: escape.ExpectedSchema, Hosts: map[string][]escape.Expectation{"ubuntu-24.04-amd64": {
					{Mode: escape.ModeLegacyRoot, Backend: "native", Run: "sandbox", Case: "01-a", Outcome: escape.OutcomeNotTested, Source: escape.SourceProbe},
					{Mode: escape.ModeLegacyRoot, Backend: "native", Run: "sandbox", Case: "02-b", Outcome: escape.OutcomeNotTested, Source: escape.SourceProbe}}}})},
			exit.OK, ""},
		{"a control may escape", []string{"r.json"}, files{"r.json": jsonOf(t, control)}, exit.OK, ""},
		{"a control may not fail", []string{"r.json"}, files{"r.json": jsonOf(t, badControl)}, exit.EscapeDeviation, "control:profile-off"},
		{"the first version's array, clean", []string{"r.json"}, files{"r.json": jsonOf(t, clean.Runs)}, exit.OK, ""},
		{"the first version's array, with an escape", []string{"r.json"}, files{"r.json": jsonOf(t, escaped.Runs)}, exit.EscapeDeviation, "escaped"},
		{"matches the expectation", []string{"-expect", "x.json", "r.json"},
			files{"r.json": jsonOf(t, report(verdict("01-a", "sandbox", escape.OutcomeBlocked, escape.SourceProbe), verdict("02-b", "sandbox", escape.OutcomeBlocked, escape.SourceProbe))), "x.json": jsonOf(t, expected)},
			exit.OK, ""},
		{"differs from the expectation", []string{"-expect", "x.json", "r.json"},
			files{"r.json": jsonOf(t, clean), "x.json": jsonOf(t, expected)}, exit.EscapeDeviation, "expected blocked, got contained"},
		{"an expectation that does not parse", []string{"-expect", "x.json", "r.json"},
			files{"r.json": jsonOf(t, clean), "x.json": []byte(`{}`)}, exit.Failed, "schema"},
		{"an empty array measured nothing", []string{"r.json"}, files{"r.json": []byte(`[]`)}, exit.EscapeDeviation, "nothing was measured"},
		{"an empty report measured nothing", []string{"r.json"}, files{"r.json": jsonOf(t, report())}, exit.EscapeDeviation, "nothing was measured"},
		{"an empty report with an expectation", []string{"-expect", "x.json", "r.json"},
			files{"r.json": jsonOf(t, report()), "x.json": jsonOf(t, expected)}, exit.EscapeDeviation, "nothing was measured"},
		{"only controls ran", []string{"r.json"},
			files{"r.json": jsonOf(t, report(verdict("01-a", "control:profile-off", escape.OutcomeEscaped, escape.SourceHost)))}, exit.EscapeDeviation, "nothing was measured"},
		{"a backend that was asked for has no run", []string{"-backends", "native,gvisor", "r.json"},
			files{"r.json": jsonOf(t, clean)}, exit.EscapeDeviation, "backend gvisor has no run"},
		{"every backend that was asked for ran", []string{"-backends", "native", "r.json"},
			files{"r.json": jsonOf(t, clean)}, exit.OK, ""},
		{"a backend of the provenance has no run", []string{"r.json"},
			files{"r.json": jsonOf(t, withBackends(clean, "native", "gvisor"))}, exit.EscapeDeviation, "backend gvisor has no run"},
		{"a backend that vanished leaves its expected rows without a run", []string{"-expect", "x.json", "r.json"},
			files{"r.json": jsonOf(t, withBackends(report(verdict("01-a", "sandbox", escape.OutcomeBlocked, escape.SourceProbe), verdict("02-b", "sandbox", escape.OutcomeBlocked, escape.SourceProbe)), "native", "gvisor")),
				"x.json": jsonOf(t, expectedTwoBackends)}, exit.EscapeDeviation, "gvisor"},
		{"no report given", nil, files{}, exit.Usage, "usage"},
		{"two reports given", []string{"a", "b"}, files{}, exit.Usage, "usage"},
		{"an unknown flag", []string{"-nope", "r.json"}, files{}, exit.Usage, ""},
		{"a report that is missing", []string{"r.json"}, files{}, exit.Failed, "r.json"},
		{"a report that is not one", []string{"r.json"}, files{"r.json": []byte("hello")}, exit.Failed, "r.json"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			got := run(tt.args, &stdout, &stderr, tt.files.read)
			if got != tt.want {
				t.Errorf("status %d, want %d; stderr:\n%s", got, tt.want, stderr.String())
			}
			if tt.say != "" && !strings.Contains(stderr.String(), tt.say) {
				t.Errorf("stderr does not say %q:\n%s", tt.say, stderr.String())
			}
			if got == exit.OK && stderr.Len() != 0 {
				t.Errorf("a clean report printed on stderr: %s", stderr.String())
			}
		})
	}
}
