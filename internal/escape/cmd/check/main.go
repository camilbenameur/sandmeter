// Command check reads the report of a run of the escape suite and fails when
// it must not be published as it is.
//
//	check [-expect FILE] REPORT.json
//
// REPORT.json is a report, or the plain array of verdicts that the first
// version of "sandmeter escape -out" wrote. The exit status is 0 when no run
// of the sandbox escaped, no run ended in an instrument error, and, with
// -expect, every run is the expected one. Controls and baselines are meant to
// escape, so only their errors count. Anything else is status 5, the status
// "sandmeter escape" itself uses for the same finding, with every offending
// row on standard error.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/camilbenameur/sandmeter/internal/escape"
	"github.com/camilbenameur/sandmeter/internal/exit"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, os.ReadFile))
}

func run(args []string, stdout, stderr io.Writer, read func(string) ([]byte, error)) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	expect := fs.String("expect", "", "compare the report with this expectation file")
	fs.Usage = func() { fmt.Fprintln(stderr, "usage: check [-expect FILE] REPORT.json") }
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

	status := exit.OK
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
