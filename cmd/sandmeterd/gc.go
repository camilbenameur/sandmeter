package main

import (
	"fmt"
	"io"
	"os"

	"github.com/camilbenameur/sandmeter/internal/exit"
	"github.com/camilbenameur/sandmeter/internal/interrupt"
	"github.com/camilbenameur/sandmeter/internal/reclaim"
)

// gc is the operator's command that removes what sandboxes left on the host
// whose process was killed. It can run at any time: it leaves live sandboxes
// alone.
func gc(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintf(stderr, "sandmeterd: gc: unexpected argument %q\n", args[0])
		return exit.Usage
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "sandmeterd: gc: it removes the cgroups, mounts and network links of sandboxes: run it as root")
		return exit.Failed
	}
	ctx, stop := interrupt.Context()
	defer stop()
	report, err := reclaim.Sweep(ctx)
	return printReport(report, err, stdout, stderr)
}

// printReport says what was removed on stdout and what was not on stderr.
// What was left alone on purpose is no failure.
func printReport(r reclaim.Report, err error, stdout, stderr io.Writer) int {
	for _, id := range r.Sandboxes {
		fmt.Fprintf(stdout, "removed sandbox %s\n", id)
	}
	for _, index := range r.Networks {
		fmt.Fprintf(stdout, "removed network %d\n", index)
	}
	for _, path := range r.Unknown {
		fmt.Fprintf(stderr, "sandmeterd: gc: left %s alone: an older version made it, and nothing says whether it is in use; a restart of the host removes it\n", path)
	}
	if err != nil {
		fmt.Fprintf(stderr, "sandmeterd: gc: %v\nrun it again once the cause is gone: what is left is still known\n", err)
		return exit.Failed
	}
	return exit.OK
}
