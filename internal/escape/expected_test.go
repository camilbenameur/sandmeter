package escape

import (
	"encoding/json"
	"strings"
	"testing"
)

func row(mode, backend, run, id string, o Outcome, s Source) Expectation {
	return Expectation{Mode: mode, Backend: backend, Run: run, Case: id, Outcome: o, Source: s}
}

// expectedFor is the expectation that matches sampleReport.
func expectedFor() Expected {
	return Expected{Schema: ExpectedSchema, Hosts: map[string][]Expectation{
		"ubuntu-24.04-amd64": {
			row(ModeLegacyRoot, "native", RunSandbox, "01-a", OutcomeBlocked, SourceProbe),
			row(ModeLegacyRoot, "native", RunSandbox, "02-b", OutcomeContained, SourceHost),
		},
	}}
}

func TestExpectedRoundTrip(t *testing.T) {
	data, err := json.Marshal(expectedFor())
	if err != nil {
		t.Fatal(err)
	}
	x, err := ParseExpected(data)
	if err != nil {
		t.Fatalf("ParseExpected: %v", err)
	}
	again, _ := json.Marshal(x)
	if string(again) != string(data) {
		t.Errorf("changed through a round trip:\n%s\n%s", data, again)
	}
	if devs := Compare(sampleReport(), x); len(devs) != 0 {
		t.Errorf("a report that matches its expectation deviates: %v", devs)
	}
}

func TestCompareFindsEveryKindOfDeviation(t *testing.T) {
	tests := []struct {
		name   string
		report func(r *Report)
		x      func(x *Expected)
		want   string // a sentence all deviations together must contain
		count  int
	}{
		{"a run with no row", func(r *Report) {
			r.Runs = append(r.Runs, sampleVerdict("03-c", "native", OutcomeBlocked, SourceProbe))
		}, nil, "not in the expectation file", 1},
		{"a row with no run", func(r *Report) { r.Runs = r.Runs[:1] }, nil, "no such run", 1},
		{"a changed outcome", func(r *Report) { r.Runs[0].Outcome = OutcomeNotTested }, nil, "expected blocked, got not-tested", 1},
		{"a changed source", func(r *Report) { r.Runs[1].Source = SourceProbe }, nil, "from the host, got it from the probe", 1},
		{"an escape", func(r *Report) { r.Runs[0].Outcome, r.Runs[0].Source = OutcomeEscaped, SourceHost }, nil, "escaped", 1},
		{"an escape that was expected away", func(r *Report) { r.Runs[0].Outcome = OutcomeEscaped },
			func(x *Expected) {
				x.Hosts["ubuntu-24.04-amd64"][0].Run = "control:profile-off"
				x.Hosts["ubuntu-24.04-amd64"][0].Outcome = OutcomeEscaped
			}, "escaped", 2},
		{"an instrument error", func(r *Report) { r.Runs[1].Outcome = OutcomeError }, nil, "error", 1},
		{"another host", func(r *Report) { r.Provenance.HostKey = "debian-12-arm64" }, nil, "no rows for host", 2},
		{"a row of another mode is not about this report", func(r *Report) { r.Provenance.Mode = ModeService }, nil, "not in the expectation file", 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, x := sampleReport(), expectedFor()
			tt.report(&r)
			if tt.x != nil {
				tt.x(&x)
			}
			devs := Compare(r, x)
			var all []string
			for _, d := range devs {
				all = append(all, d.String())
			}
			if len(devs) != tt.count || !strings.Contains(strings.Join(all, "\n"), tt.want) {
				t.Errorf("%d deviations %q, want %d containing %q", len(devs), all, tt.count, tt.want)
			}
		})
	}
}

func TestCompareDoesNotAskForBackendsThatWereNotRun(t *testing.T) {
	x := expectedFor()
	x.Hosts["ubuntu-24.04-amd64"] = append(x.Hosts["ubuntu-24.04-amd64"],
		row(ModeLegacyRoot, "gvisor", RunSandbox, "01-a", OutcomeBlocked, SourceProbe))
	if devs := Compare(sampleReport(), x); len(devs) != 0 {
		t.Errorf("a row for a backend that did not run: %v", devs)
	}
}

// A backend the report says it ran, and that has no run at all, is a
// vanished backend: its rows are missing, not "not asked for".
func TestCompareAsksForTheBackendsOfTheProvenance(t *testing.T) {
	x := expectedFor()
	x.Hosts["ubuntu-24.04-amd64"] = append(x.Hosts["ubuntu-24.04-amd64"],
		row(ModeLegacyRoot, "gvisor", RunSandbox, "01-a", OutcomeBlocked, SourceProbe))
	r := sampleReport()
	r.Provenance.Backends = []BackendProvenance{{Name: "native"}, {Name: "gvisor"}}
	devs := Compare(r, x)
	if len(devs) != 1 || devs[0].Backend != "gvisor" || !strings.Contains(devs[0].Message, "no such run") {
		t.Errorf("deviations %v, want the missing run of gvisor", devs)
	}
}

func TestExpectedRowsOfAnyHostAreOverriddenByTheHostsOwn(t *testing.T) {
	x := Expected{Schema: ExpectedSchema, Hosts: map[string][]Expectation{
		AnyHost: {
			row(ModeLegacyRoot, "native", RunSandbox, "01-a", OutcomeBlocked, SourceProbe),
			row(ModeLegacyRoot, "native", RunSandbox, "02-b", OutcomeBlocked, SourceProbe),
		},
		"ubuntu-24.04-amd64": {row(ModeLegacyRoot, "native", RunSandbox, "02-b", OutcomeContained, SourceHost)},
	}}
	if devs := Compare(sampleReport(), x); len(devs) != 0 {
		t.Errorf("deviations: %v", devs)
	}
	r := sampleReport()
	r.Provenance.HostKey = "debian-12-arm64"
	devs := Compare(r, x)
	if len(devs) != 1 || devs[0].Case != "02-b" {
		t.Errorf("on another host the rows of * hold, so only 02-b differs: %v", devs)
	}
}

func TestParseExpectedRefuses(t *testing.T) {
	good := func() Expected { return expectedFor() }
	tests := []struct {
		name string
		edit func(x *Expected)
		want string
	}{
		{"an escape of the sandbox", func(x *Expected) {
			x.Hosts["ubuntu-24.04-amd64"][0].Outcome = OutcomeEscaped
		}, "cannot be expected to escape"},
		{"unknown outcome", func(x *Expected) { x.Hosts["ubuntu-24.04-amd64"][0].Outcome = "exposed" }, "outcome"},
		{"no source", func(x *Expected) { x.Hosts["ubuntu-24.04-amd64"][0].Source = "" }, "source"},
		{"unknown mode", func(x *Expected) { x.Hosts["ubuntu-24.04-amd64"][0].Mode = "remote" }, "mode"},
		{"bad run", func(x *Expected) { x.Hosts["ubuntu-24.04-amd64"][0].Run = "control:" }, "run"},
		{"the same run twice", func(x *Expected) {
			rows := x.Hosts["ubuntu-24.04-amd64"]
			x.Hosts["ubuntu-24.04-amd64"] = append(rows, rows[0])
		}, "twice"},
		{"another schema", func(x *Expected) { x.Schema = "sandmeter.escape-expected/v2" }, "schema"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x := good()
			tt.edit(&x)
			data, _ := json.Marshal(x)
			if _, err := ParseExpected(data); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %v, want one that mentions %q", err, tt.want)
			}
		})
	}
	// An escape of a control is how a control shows that a case can see: it
	// is allowed.
	x := good()
	x.Hosts["ubuntu-24.04-amd64"] = append(x.Hosts["ubuntu-24.04-amd64"],
		row(ModeLegacyRoot, "native", "control:profile-off", "01-a", OutcomeEscaped, SourceHost))
	data, _ := json.Marshal(x)
	if _, err := ParseExpected(data); err != nil {
		t.Errorf("a control that escapes: %v", err)
	}
	if _, err := ParseExpected([]byte(`{"schema":"sandmeter.escape-expected/v1","hosts":{},"extra":1}`)); err == nil {
		t.Error("an unknown field was accepted")
	}
}
