// Command check reads the report of a run of the escape suite and fails when
// it must not be published as it is.
//
//	check [-expect FILE] [-backends a,b] REPORT.json
//
// REPORT.json is a report, or the plain array of verdicts that the first
// version of "sandmeter escape -out" wrote. The exit status is 0 when no run
// of the sandbox escaped, no run ended in an instrument error, and, with
// -expect, every run is the expected one. A report with no run of the sandbox
// is a failure too, as is a backend that has no run: the ones the report
// names in its provenance, and the ones -backends lists, which the caller
// uses for a report that has no provenance. Without -expect, a backend whose
// sandbox runs hold no blocked or contained row fails too: a report in which
// every row is not-tested or not-enforced measured nothing that held. Controls and baselines are meant to
// escape, so only their errors count. Anything else is status 5, the status
// "sandmeter escape" itself uses for the same finding, with every offending
// row on standard error.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/camilbenameur/sandmeter/internal/escape"
	"github.com/camilbenameur/sandmeter/internal/exit"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, os.ReadFile))
}

// hasBackend says whether the report names the backend in its provenance.
func hasBackend(r escape.Report, name string) bool {
	for _, b := range r.Provenance.Backends {
		if b.Name == name {
			return true
		}
	}
	return false
}

func run(args []string, stdout, stderr io.Writer, read func(string) ([]byte, error)) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	expect := fs.String("expect", "", "compare the report with this expectation file")
	backends := fs.String("backends", "", "backends that must have runs, comma separated")
	fs.Usage = func() { fmt.Fprintln(stderr, "usage: check [-expect FILE] [-backends a,b] REPORT.json") }
	if err := fs.Parse(args); err != nil {
		return exit.Usage
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return exit.Usage
	}

	data, err := read(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "check: %v\n", err)
		return exit.Failed
	}
	// A bare array of verdicts has no provenance: it is taken to come from
	// the machine that reads it, which is how the gate uses it.
	report, _, err := escape.ReadReport(data, escape.HostProvenance(read))
	if err != nil {
		fmt.Fprintf(stderr, "check: %s: %v\n", fs.Arg(0), err)
		return exit.Failed
	}

	for _, name := range strings.Split(*backends, ",") {
		if name = strings.TrimSpace(name); name != "" && !hasBackend(report, name) {
			report.Provenance.Backends = append(report.Provenance.Backends, escape.BackendProvenance{Name: name})
		}
	}

	status := exit.OK
	// A report that measured nothing says nothing: an empty array must not
	// pass for a clean run, whatever the expectation file holds.
	sandboxRuns := map[string]int{}
	for _, v := range report.Runs {
		if v.Run == escape.RunSandbox {
			sandboxRuns[v.Backend]++
		}
	}
	if len(sandboxRuns) == 0 {
		fmt.Fprintf(stderr, "check: %s holds no run of the sandbox: nothing was measured\n", fs.Arg(0))
		status = exit.EscapeDeviation
	}
	for _, b := range report.Provenance.Backends {
		if len(sandboxRuns) > 0 && sandboxRuns[b.Name] == 0 {
			fmt.Fprintf(stderr, "check: backend %s has no run of the sandbox in %s\n", b.Name, fs.Arg(0))
			status = exit.EscapeDeviation
		}
	}
	// Until an expectation file says what each row must be, a backend whose
	// rows are all "not-tested" or "not-enforced" (a sink that could not be
	// set up, a runner that finds a reason for every case) would pass for a
	// clean run. Each backend must show at least one row where the
	// isolation held: blocked or contained.
	if *expect == "" {
		held := map[string]bool{}
		for _, v := range report.Runs {
			if v.Run == escape.RunSandbox && (v.Outcome == escape.OutcomeBlocked || v.Outcome == escape.OutcomeContained) {
				held[v.Backend] = true
			}
		}
		for backend := range sandboxRuns {
			if !held[backend] {
				fmt.Fprintf(stderr, "check: backend %s has no blocked or contained row in %s: nothing shows the isolation was measured (pass -expect once an expectation file exists)\n", backend, fs.Arg(0))
				status = exit.EscapeDeviation
			}
		}
	}
	for _, v := range report.Runs {
		bad := v.Outcome == escape.OutcomeError || (v.Run == escape.RunSandbox && v.Outcome == escape.OutcomeEscaped)
		if bad {
			fmt.Fprintf(stderr, "check: %s on %s (%s): %s: %s\n", v.CaseID, v.Backend, v.Run, v.Outcome, v.Reason)
			status = exit.EscapeDeviation
		}
	}
	if *expect != "" {
		xdata, err := read(*expect)
		if err != nil {
			fmt.Fprintf(stderr, "check: %v\n", err)
			return exit.Failed
		}
		expected, err := escape.ParseExpected(xdata)
		if err != nil {
			fmt.Fprintf(stderr, "check: %s: %v\n", *expect, err)
			return exit.Failed
		}
		for _, d := range escape.Compare(report, expected) {
			fmt.Fprintf(stderr, "check: deviation: %s\n", d)
			status = exit.EscapeDeviation
		}
	}

	fmt.Fprintf(stdout, "%d runs:", len(report.Runs))
	for _, o := range escape.Outcomes {
		fmt.Fprintf(stdout, " %s %d", o, report.Totals[o])
	}
	fmt.Fprintln(stdout)
	return status
}
