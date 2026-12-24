// Package interrupt turns the signals that end a command line into the
// cancellation of its context, so that the command tears its sandbox down
// before the process exits.
package interrupt

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// Context returns a context that SIGINT, SIGTERM and SIGHUP cancel. A SIGHUP
// that the process was started to ignore, as under nohup, stays ignored.
//
// It also takes SIGPIPE, so that writing to a closed pipe returns an error
// instead of ending the process before the teardown. SIGPIPE is caught and
// not ignored: an ignored signal is inherited by the programs the process
// executes, a caught one is not.
func Context() (context.Context, context.CancelFunc) {
	// Nothing reads the channel: the write that failed reports the error.
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
	sigs := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if !signal.Ignored(syscall.SIGHUP) {
		sigs = append(sigs, syscall.SIGHUP)
	}
	return signal.NotifyContext(context.Background(), sigs...)
}
