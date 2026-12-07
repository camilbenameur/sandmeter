//go:build linux

package native

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// checkText refuses a string that cannot travel to the sandbox as it is: one
// that is not valid UTF-8, or holds a NUL byte, which ends a C string early.
// The error names the argument by what it is, never by its content.
func checkText(what, s string) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("%w: %s is not valid UTF-8", sandbox.ErrInvalid, what)
	}
	if strings.ContainsRune(s, 0) {
		return fmt.Errorf("%w: %s holds a NUL byte", sandbox.ErrInvalid, what)
	}
	return nil
}

// checkExec validates the arguments of one Exec before anything is built for
// it. wall is the wall limit of the Spec. A non-nil error means that nothing
// was attempted.
//
// Invariant: no string reaches the init that the kernel would cut at a NUL
// byte, which would run a different command from the one that was recorded.
func checkExec(argv []string, opts sandbox.ExecOptions, wall sandbox.Limit) error {
	if len(argv) == 0 {
		return fmt.Errorf("%w: no command", sandbox.ErrInvalid)
	}
	for i, a := range argv {
		if err := checkText(fmt.Sprintf("argument %d of the command", i), a); err != nil {
			return err
		}
	}
	if argv[0] == "" {
		return fmt.Errorf("%w: the command name is empty", sandbox.ErrInvalid)
	}
	if err := checkText("the working directory", opts.Workdir); err != nil {
		return err
	}
	if opts.Workdir != "" && !strings.HasPrefix(opts.Workdir, "/") {
		return fmt.Errorf("%w: the working directory is not an absolute path", sandbox.ErrInvalid)
	}
	for i, e := range opts.Env {
		if err := checkText(fmt.Sprintf("environment entry %d", i), e); err != nil {
			return err
		}
		if eq := strings.IndexByte(e, '='); eq <= 0 {
			return fmt.Errorf("%w: environment entry %d is not NAME=value", sandbox.ErrInvalid, i)
		}
	}
	if opts.Timeout < 0 {
		return fmt.Errorf("%w: a negative timeout (%v)", sandbox.ErrUnsupported, opts.Timeout)
	}
	if limit, limited := wall.Duration(); limited && opts.Timeout > limit {
		return fmt.Errorf("%w: a timeout of %v is longer than the wall limit of the session, %v: an option never widens what the policy set",
			sandbox.ErrUnsupported, opts.Timeout, limit)
	}
	return nil
}

// effectiveWall returns the time a command may run: the wall limit of the
// Spec, shortened by the timeout of the options. 0 means no limit.
func effectiveWall(wall sandbox.Limit, timeout time.Duration) time.Duration {
	limit, limited := wall.Duration()
	switch {
	case timeout > 0 && (!limited || timeout < limit):
		return timeout
	case limited:
		return limit
	}
	return 0
}

// mergeEnv returns the environment of a command: the Spec's entries, then
// those of the options, a name that appears again taking the last value and
// the position of its first appearance.
func mergeEnv(base, extra []string) []string {
	var out []string
	at := map[string]int{}
	for _, list := range [][]string{base, extra} {
		for _, kv := range list {
			name, _, _ := strings.Cut(kv, "=")
			if i, seen := at[name]; seen {
				out[i] = kv
				continue
			}
			at[name] = len(out)
			out = append(out, kv)
		}
	}
	return out
}
