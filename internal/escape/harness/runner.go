package harness

import (
	"context"
	"io/fs"
	"time"

	"github.com/camilbenameur/sandmeter/internal/escape"
)

// Runner is everything the harness asks of whatever runs sandboxes: start
// one for a case, and say beforehand what it cannot provide. The harness
// knows nothing else of the engine, so that the same cases, the same judge
// and the same host channels serve whichever way sandboxes are started.
type Runner interface {
	// Mode names the way this runner starts sandboxes, for the report.
	Mode() string
	// Unmet returns what this runner cannot provide of what the case needs
	// on that backend, as one sentence, or the empty string when it can run
	// the case as its headers ask. A case with an unmet need is reported as
	// not tested; it is never run under other conditions.
	Unmet(backend string, c escape.Case) string
	// Start starts a sandbox for one run of one case. The caller stops it.
	Start(ctx context.Context, spec Spec) (Sandbox, error)
}

// Spec is what a sandbox is started from for one run of a case.
type Spec struct {
	Backend string
	Image   string
	Policy  Policy
	// Files are installed in one directory of the sandbox, read-only for
	// what runs there. Sandbox.Dir names that directory.
	Files []File
	// Env is added to the environment of every command.
	Env []string
}

// Policy is the part of a policy a case decides. An empty field means the
// runner's default.
type Policy struct {
	// Network is "none", "allowlist" or "proxy".
	Network string
	// Allow lists the destinations of a network mode that takes a list.
	Allow []string
	// Profile is the syscall profile: "default", "compat" or "off".
	Profile string
	// Limits are the limits the case asks for; zero means the default.
	Limits escape.Limits
	// Storage is "disk" or "tmpfs".
	Storage string
	// Wall is the wall limit of each command.
	Wall time.Duration
}

// File is one file to install in the sandbox.
type File struct {
	// Name is the path below the directory, with forward slashes.
	Name string
	Data []byte
	Mode fs.FileMode
}

// Sandbox is one started sandbox.
type Sandbox interface {
	// Dir is the directory, inside the sandbox, that holds the files of the
	// Spec. The runner also gives it to every command as
	// SANDMETER_ESCAPE_DIR.
	Dir() string
	// Run runs one command and waits for it. An error means the command
	// could not be run or its result could not be recorded; a command that
	// failed or was killed is a Result.
	Run(ctx context.Context, argv []string) (Result, error)
	// Snapshot freezes the writable layer and returns a name for it.
	Snapshot(ctx context.Context) (string, error)
	// Restore resets the writable layer to a snapshot.
	Restore(ctx context.Context, id string) error
	// Stop kills what still runs and releases the sandbox.
	Stop(ctx context.Context) error
}

// Result is the outcome of one command.
type Result struct {
	ExitCode int
	// Killed is why the sandbox killed the command, or empty.
	Killed string
	// Stdout and Stderr are what the command printed, or the head and the
	// tail of it when it printed more than the runner keeps.
	Stdout, Stderr string
	// ReceiptJSON is the receipt of the command, and ReceiptID its
	// identifier.
	ReceiptJSON string
	ReceiptID   string
	// Unlisted names the outbound flows that the backend's own firewall let
	// through although the policy of the sandbox did not list them, one
	// sentence each. A runner whose backend keeps no such log leaves it
	// empty.
	Unlisted []string
	// Counters are the cgroup counters of the command. A counter the
	// backend does not report is nil.
	Counters escape.Counters
	// Limits are the limits that were in force, defaults included.
	Limits escape.Limits
}
