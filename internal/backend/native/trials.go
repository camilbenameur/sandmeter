//go:build linux

package native

import "github.com/camilbenameur/sandmeter/internal/hostprobe"

// Trials returns the trials this backend supplies to the host probe: the
// answers to the checks that can only be given by building the backend's own
// mechanism in a throwaway child (see hostprobe.Trial). Those are the check
// that a sandbox can be kept from creating user namespaces of its own, which
// every native session requires, and the check that the listener of the
// egress proxy can be served from the host side.
//
// Whoever runs the probe puts what this returns into the Trials field of the
// probe's options; in the product that is the worker, once per connection.
// The map is the backend's to fill: a trial is started the way a sandbox is,
// through the entry point of its first process, so that what is tried is
// what will run.
//
// It is empty until the backend builds those trials, and then both checks
// read Unknown, so the backend reports a problem and starts no session. An
// empty map is a correct answer for a backend that supplies none; a trial
// must never be replaced by a function that answers Yes without trying.
func Trials() hostprobe.Trials {
	return hostprobe.Trials{}
}
