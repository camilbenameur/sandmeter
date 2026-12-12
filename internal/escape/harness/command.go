package harness

import (
	"context"
	"fmt"
	"io"

	"github.com/camilbenameur/sandmeter/internal/client"
	"github.com/camilbenameur/sandmeter/internal/exit"
)

// Command is the body of "sandmeter escape": it parses args, connects to the
// service through connect, runs the suite and prints the report on stdout and
// the progress on stderr. It returns the exit status of the command, which
// the caller returns unchanged.
//
// In this version the suite cannot yet start its sandboxes through the
// service: it says so and returns the status of a host that cannot run.
// The signature is the one the command line calls, so that it does not
// change when the body is written. connect is not called until the body can
// use the client.
func Command(ctx context.Context, connect client.Connect, args []string, stdout, stderr io.Writer) int {
	_, _, _, _ = ctx, connect, args, stdout
	fmt.Fprintln(stderr, "sandmeter escape: the escape harness for the service is not built in this version")
	return exit.HostCannotRun
}
