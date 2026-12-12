package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/camilbenameur/sandmeter/internal/bench"
	"github.com/camilbenameur/sandmeter/internal/layout"
)

var benchAbout = `usage: sandmeter-lab bench [flags]

Measures what a sandboxed command costs on this machine and prints the
figures as Markdown tables, each column defined under them. With -out the
record is also written as JSON, with every sample.

Start latency is wall time on the host: "exec in a warm session" is one run
of true in a session that is already started, the signed record of the
command included; "cold session" is start, run, stop.

The overhead ratios compare a workload in the sandbox with a baseline:
` + benchBaselineHelp + `

Every backend is checked before anything is measured. If a backend fails
part-way, what was measured is still printed and written, with the failure
marked, and the exit status is 1.

Exit status: 0 everything asked for was measured; 2 wrong command line;
1 anything else.

flags:
`

// benchBaselineHelp is the description of the baseline, wrapped for a
// terminal.
var benchBaselineHelp = wrap(bench.BaselineDescription, 76)

func cmdBench(ctx context.Context, args []string, stdout io.Writer, sur *surroundings) error {
	fs := newFlagSet("bench", benchAbout, sur)
	backendsFlag := fs.String("backends", "native", "comma-separated backends to measure, in order")
	img := fs.String("image", layout.DefaultImage, "image reference")
	starts := fs.Int("n", 100, "samples of each start latency: runs of true in a warm session, and cold sessions")
	snaps := fs.Int("snapshots", 20, "snapshot and restore cycles")
	conc := fs.Int("concurrency", 20, "sandboxes started at once")
	overhead := fs.Int("overhead-runs", bench.MinOverheadRuns, fmt.Sprintf("samples of each overhead workload on each side, at least %d", bench.MinOverheadRuns))
	cpuSeconds := fs.Float64("cpu-seconds", 8, "how long the CPU loop is sized to run; a ratio from a loop under 5 s is marked as unfit to publish")
	allowMissing := fs.Bool("allow-missing-baseline", false, "succeed even if the baseline could not be measured: no ratio is printed, the reason is")
	out := fs.String("out", "", "write the record as JSON to this file")
	if err := parse(fs, args); err != nil {
		return err
	}
	ver, commit := labBuild()
	opts := bench.Options{
		Image: *img, Backends: strings.Split(*backendsFlag, ","),
		StartRuns: *starts, SnapRuns: *snaps, Concurrency: *conc,
		OverheadRuns: *overhead, CPUSeconds: *cpuSeconds, AllowMissingBaseline: *allowMissing,
		Build: bench.Build{Version: ver, Commit: commit},
		Log:   func(s string) { fmt.Fprintln(sur.stderr, s) },
	}
	if err := opts.Validate(); err != nil {
		return usageError{err}
	}
	sandboxes, err := sur.benchSandboxes(&opts)
	if err != nil {
		return err
	}
	rec, runErr := bench.Run(ctx, sandboxes, opts)
	if errors.Is(runErr, bench.ErrUnknownBackend) {
		return usageError{runErr}
	}
	if len(rec.Backends) == 0 && runErr != nil {
		// Nothing was measured: there is no record to print or to write.
		return runErr
	}
	// What was measured is printed and written, whatever happened after.
	writeErr := writeJSON(*out, rec)
	fmt.Fprint(stdout, rec.Markdown())
	return errors.Join(runErr, writeErr)
}

// realBenchSandboxes returns what starts the measured sessions on this
// machine, and completes the options with what only this machine knows:
// the ids of the sandboxes and where their writable layers live.
func realBenchSandboxes(opts *bench.Options) (bench.Sandboxes, error) {
	host, err := newLabHost(filepath.Join(home(), "bench-receipts"))
	if err != nil {
		return nil, err
	}
	opts.IDBase, opts.IDCount, opts.StateDir = idShift, idCount, home()
	return benchSandboxes{host}, nil
}

// benchSandboxes adapts the lab's sessions to the benchmark.
type benchSandboxes struct{ host *labHost }

func (b benchSandboxes) Probe(_ context.Context, backend string) (bench.BackendInfo, error) {
	ver, err := b.host.probe(backend)
	if errors.Is(err, errUnknownBackend) {
		err = fmt.Errorf("%w: %w", bench.ErrUnknownBackend, err)
	}
	return bench.BackendInfo{Version: ver}, err
}

func (b benchSandboxes) Start(ctx context.Context, backend string, opts bench.StartOptions) (bench.Session, error) {
	s, err := b.host.start(ctx, backend, opts.Image, opts.Policy, nil, nil)
	if err != nil {
		return nil, err
	}
	return benchSession{s}, nil
}

type benchSession struct{ s *labSession }

func (b benchSession) Info() bench.SessionInfo {
	return bench.SessionInfo{ImageDigest: b.s.info.ImageDigest, Layers: b.s.info.Layers}
}

func (b benchSession) Run(ctx context.Context, argv []string) (bench.Result, error) {
	r, err := b.s.run(ctx, argv)
	return bench.Result{ExitCode: r.ExitCode, Killed: r.Killed, Stderr: r.Stderr, Duration: r.Duration}, err
}

func (b benchSession) Snapshot(ctx context.Context) (string, error) { return b.s.snapshot(ctx) }
func (b benchSession) Restore(ctx context.Context, id string) error { return b.s.restore(ctx, id) }
func (b benchSession) Stop(ctx context.Context) error               { return b.s.stop(ctx) }

// wrap breaks text into lines of at most width characters, indented by two
// spaces.
func wrap(text string, width int) string {
	var b strings.Builder
	line := " "
	for _, word := range strings.Fields(text) {
		if len(line)+1+len(word) > width {
			b.WriteString(line + "\n")
			line = " "
		}
		line += " " + word
	}
	return b.String() + line
}
