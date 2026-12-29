// Command sandmeterd is the root side of sandmeter: the service that
// unprivileged sandmeter clients reach through a Unix socket, the operator's
// commands, and the hidden entry points that the root side re-executes
// itself as (see package hidden).
//
// It links neither the MCP SDK nor a model SDK: nothing that parses what an
// agent or a model wrote runs as root. A test of the import graph holds that.
//
// The service is not built yet, nor are the operator's commands but gc: this
// file is the skeleton they replace.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/camilbenameur/sandmeter/internal/exit"
)

func main() {
	dispatchHidden()
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is the visible command line.
func run(args []string, stdout, stderr io.Writer) int {
	switch {
	case len(args) == 0, args[0] == "serve":
		fmt.Fprintln(stderr, "sandmeterd: the root service is not built in this version")
		return exit.Failure
	case args[0] == "gc":
		return gc(args[1:], stdout, stderr)
	}
	fmt.Fprintf(stderr, "sandmeterd: unknown command %q; this version has gc, which removes what killed sandboxes left\n", args[0])
	return exit.Usage
}
