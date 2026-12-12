package main

import (
	"errors"
	"fmt"
)

// envThrowawayHost names the environment variable that stands in for the
// -throwaway-host flag.
const envThrowawayHost = "SANDMETER_THROWAWAY_HOST"

// throwawayHost is the one gate in front of everything in the lab that asks
// an attacker to get out of a sandbox on this machine. It returns nil only
// when the caller has named the machine: the value of the flag, or else of
// the environment variable, must equal the host name.
//
// Naming the host is an acknowledgement that cannot be made by accident or
// carried over from another machine. A switch such as "1" or "true" can sit
// in a shell profile or a copied command line, and CI=true is set by tools
// that have nothing to do with this one: neither opens the gate. A name
// that was right on the machine the command was written for is wrong on
// the next one.
func throwawayHost(named string, getenv func(string) string, hostname func() (string, error)) error {
	if named == "" {
		named = getenv(envThrowawayHost)
	}
	refusal := "refusing to run: this command asks an attacker to break out of a sandbox on this machine, " +
		"so it runs only on a machine that can be thrown away, and only when told its name: " +
		"pass -throwaway-host NAME (or set " + envThrowawayHost + "=NAME), where NAME is what `hostname` prints here"
	if named == "" {
		return errors.New(refusal)
	}
	host, err := hostname()
	if err != nil {
		return fmt.Errorf("%s; the host name could not be read: %w", refusal, err)
	}
	if host == "" || named != host {
		return fmt.Errorf("%s; %q is not the name of this machine", refusal, named)
	}
	return nil
}
