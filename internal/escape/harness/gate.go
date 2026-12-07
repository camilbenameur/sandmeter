package harness

import (
	"errors"
	"fmt"
)

// EnvThrowaway names the variable by which somebody declares that a machine
// may be thrown away: it must hold the machine's own host name.
const EnvThrowaway = "SANDMETER_THROWAWAY_HOST"

// ErrNotThrowaway is wrapped by the refusal of Throwaway.
var ErrNotThrowaway = errors.New("this machine was not declared disposable")

// Throwaway refuses to go on unless the machine was declared disposable. It
// is the gate of everything here that changes state shared by the whole
// host, or that lets a sandboxed program try to.
//
// The variable must hold the host name, not a flag such as "1": a value
// copied from a document or left in a shell profile then opens the gate on
// one machine only, the one it was written for.
func Throwaway(getenv func(string) string, hostname func() (string, error)) error {
	name, err := hostname()
	if err != nil || name == "" {
		return fmt.Errorf("%w: its host name cannot be read (%v), so %s cannot be checked", ErrNotThrowaway, err, EnvThrowaway)
	}
	if got := getenv(EnvThrowaway); got != name {
		return fmt.Errorf("%w: the escape suite listens on addresses of the host and lets sandboxed scripts try to change kernel settings, "+
			"which they do if the isolation fails. Run it on a machine you can throw away, and say so by setting %s=%s (it is %q). "+
			"sudo resets the environment, so write the variable after it: sudo env %s=%s ... (or sudo -E with the variable exported)",
			ErrNotThrowaway, EnvThrowaway, name, got, EnvThrowaway, name)
	}
	return nil
}
