// Package bench measures what a sandboxed command costs: how long it takes
// to run one in a session that is already started and in a session started
// for it, how long snapshots and restores take, how much slower CPU and I/O
// work runs than the same binaries without isolation, and what starting
// many sandboxes at once adds.
//
// Every figure is wall time measured on the host, around the call a user of
// the sandbox would make, and every column of the rendered table is defined
// under it in those terms. The duration that the backend reports for a
// command covers the command alone; it is kept as a row of its own, under
// that name, and never passed off as the cost of a sandboxed command.
//
// A record carries the machine, the versions and every sample it was
// computed from; numbers from different machines are not comparable. It
// does not carry the machine's name.
//
// The package starts no sandbox itself: it measures through the two small
// interfaces it declares, Sandboxes and Session.
package bench

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/camilbenameur/sandmeter/policy"
)

// Sandboxes starts the sessions that are measured.
type Sandboxes interface {
	// Probe says whether a backend can start a sandbox on this host,
	// without starting one. It returns ErrUnknownBackend, wrapped, for a
	// name that is not a backend.
	Probe(ctx context.Context, backend string) (BackendInfo, error)
	// Start starts a session on a backend.
	Start(ctx context.Context, backend string, opts StartOptions) (Session, error)
}

// ErrUnknownBackend is what Probe wraps for a name that is not a backend.
var ErrUnknownBackend = errors.New("unknown backend")

// BackendInfo describes a backend that can run.
type BackendInfo struct {
	// Version is the version of the runtime the backend wraps, if any.
	Version string
}

// StartOptions is what a measured session is started with.
type StartOptions struct {
	Image  string
	Policy policy.Policy
}

// Session is one started sandbox.
type Session interface {
	Info() SessionInfo
	// Run executes argv in the sandbox, waits for it and writes its signed
	// record: the call a user of the sandbox makes for one command.
	Run(ctx context.Context, argv []string) (Result, error)
	// Snapshot freezes the writable layer and Restore goes back to a
	// snapshot.
	Snapshot(ctx context.Context) (string, error)
	Restore(ctx context.Context, id string) error
	Stop(ctx context.Context) error
}

// SessionInfo is what the benchmark needs to know about a session's image.
type SessionInfo struct {
	ImageDigest string
	// Layers are the directories of the image's layers, bottom layer first:
	// the baseline makes its root from them.
	Layers []string
}

// Result is the outcome of one command.
type Result struct {
	ExitCode int
	// Killed says why the sandbox killed the command; empty when it did not.
	Killed string
	Stderr []byte
	// Duration is the run time of the command as the backend reports it.
	Duration time.Duration
}

// Build identifies the program that measures.
type Build struct {
	Version, Commit string
}

// Options select how much to measure, and with what.
type Options struct {
	Image string
	// Backends are measured in this order.
	Backends []string
	// StartRuns is the number of samples of each start latency.
	StartRuns int
	// SnapRuns is the number of snapshot and restore cycles.
	SnapRuns int
	// Concurrency is the number of sandboxes started at once.
	Concurrency int
	// OverheadRuns is the number of samples of each overhead workload on
	// each side; at least MinOverheadRuns.
	OverheadRuns int
	// CPUSeconds is how long the CPU loop is sized to run. A loop shorter
	// than 5 s gives a ratio that the rendered record marks as unfit to
	// publish.
	CPUSeconds float64
	// AllowMissingBaseline lets a run succeed when the baseline could not
	// be measured: the ratios are then absent, with the reason.
	AllowMissingBaseline bool
	// IDBase and IDCount are the host ids the image's layers were extracted
	// with: root of the baseline's child is mapped to them.
	IDBase, IDCount uint32
	// StateDir is a directory of the filesystem that holds the sandboxes'
	// writable layers. The baseline writes its own next to them, and the
	// record names the filesystem type.
	StateDir string
	Build    Build
	// Now is the clock for the record's date; nil means time.Now.
	Now func() time.Time
	// Log receives progress lines; it may be nil.
	Log func(string)

	// newBaseline replaces NewBaseline in tests.
	newBaseline func(info SessionInfo) (baselineRunner, error)
}

// baselineRunner is the part of Baseline the measures use.
type baselineRunner interface {
	Run(ctx context.Context, script string) (BaselineRun, error)
	Close() error
}

// maxCPUSeconds keeps the CPU loop well inside the time limit of one
// command under the default policy, on both sides and on a busy machine.
const maxCPUSeconds = 30

// MinOverheadRuns is the least number of samples from which a minimum, a
// median and a maximum are printed.
const MinOverheadRuns = 10

// Sizes of the workloads that no option changes.
const (
	// ioBytes is the size of the file the I/O workload copies.
	ioBytes = 128 << 20
	// restoreFileCount is the number of files created before the restore
	// that is not the best case.
	restoreFileCount = 1000
	// sleepSeconds is how long each sandbox of the concurrency measure
	// sleeps.
	sleepSeconds = 2
	// pilotSeconds is how long the pilot loop that sizes the CPU workload is
	// meant to run.
	pilotSeconds = 1.0
	// calibrationLoops is the size of the loop that is timed once to size
	// the CPU workload.
	calibrationLoops = 300_000
)

// Validate checks the options and puts the backend names in their plain
// form. It is the whole check of what a command line can get wrong: nothing
// is measured before it passes.
func (o *Options) Validate() error {
	var names []string
	seen := map[string]bool{}
	for _, name := range o.Backends {
		name = strings.TrimSpace(name)
		switch {
		case name == "":
			return errors.New("bench: an empty backend name (check the commas of -backends)")
		case seen[name]:
			return fmt.Errorf("bench: backend %q is listed twice", name)
		}
		seen[name] = true
		names = append(names, name)
	}
	if len(names) == 0 {
		return errors.New("bench: no backend to measure")
	}
	o.Backends = names
	for _, n := range []struct {
		name  string
		value int
	}{{"-n", o.StartRuns}, {"-snapshots", o.SnapRuns}, {"-concurrency", o.Concurrency}} {
		if n.value < 1 {
			return fmt.Errorf("bench: %s must be at least 1, got %d", n.name, n.value)
		}
	}
	if o.OverheadRuns < MinOverheadRuns {
		return fmt.Errorf("bench: -overhead-runs must be at least %d, got %d: a minimum, a median and a maximum of fewer samples say little", MinOverheadRuns, o.OverheadRuns)
	}
	if !(o.CPUSeconds > 0) || o.CPUSeconds > maxCPUSeconds {
		return fmt.Errorf("bench: -cpu-seconds must be above 0 and at most %d, got %v", maxCPUSeconds, o.CPUSeconds)
	}
	if o.Image == "" {
		return errors.New("bench: no image")
	}
	return nil
}

func (o *Options) logf(format string, args ...any) {
	if o.Log != nil {
		o.Log(fmt.Sprintf(format, args...))
	}
}

// benchPolicy is the policy of every measured session: the built-in
// default, so that what is measured is what a session gets when its policy
// says nothing.
func benchPolicy() policy.Policy { return policy.Default() }

// Run measures every backend of opts, in order.
//
// Every backend is probed before the first is measured: a backend that
// cannot run on this host fails the run at once, instead of after the
// others were measured for nothing. A failure during the measures is
// different: the record then holds everything measured so far, with the
// failure marked on the backend it happened in, and is returned together
// with the error.
func Run(ctx context.Context, sb Sandboxes, opts Options) (Record, error) {
	if err := opts.Validate(); err != nil {
		return Record{}, err
	}
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	rec := Record{
		Schema: Schema, Date: now().UTC(), Image: opts.Image,
		Environment: environment(opts.StateDir, opts.Build),
		Settings: Settings{
			StartRuns: opts.StartRuns, SnapshotRuns: opts.SnapRuns, Concurrency: opts.Concurrency,
			OverheadRuns: opts.OverheadRuns, CPUSeconds: opts.CPUSeconds, IOBytes: ioBytes, SleepSeconds: sleepSeconds,
		},
		Backends: []Backend{},
	}
	infos := make([]BackendInfo, len(opts.Backends))
	for i, name := range opts.Backends {
		info, err := sb.Probe(ctx, name)
		if err != nil {
			return rec, fmt.Errorf("bench: nothing was measured: %w", err)
		}
		infos[i] = info
	}
	for i, name := range opts.Backends {
		opts.logf("%s: measuring", name)
		br := Backend{Backend: name, Version: infos[i].Version}
		err := measure(ctx, sb, opts, &br)
		// A backend that failed before its first measure has samples of
		// nothing; its measures still read as empty lists, not as null.
		br.fill()
		if err != nil {
			br.Error = err.Error()
			rec.Backends = append(rec.Backends, br)
			rec.Error = fmt.Sprintf("backend %s failed: %v", name, err)
			if rest := opts.Backends[i+1:]; len(rest) > 0 {
				rec.Error += "; not measured: " + strings.Join(rest, ", ")
			}
			return rec, fmt.Errorf("bench: %s: %w", name, err)
		}
		rec.Backends = append(rec.Backends, br)
	}
	return rec, nil
}

// fill gives every measure that was not taken an empty list of samples.
func (b *Backend) fill() {
	for _, m := range []*Measure{&b.ExecWarm, &b.ColdSession, &b.CommandOnly, &b.Snapshot, &b.RestoreEmpty, &b.RestoreFiles,
		&b.CPU.Sandbox, &b.CPU.Baseline, &b.IO.Sandbox, &b.IO.Baseline} {
		if m.Samples == nil {
			m.Samples = []float64{}
		}
	}
}

// stopTimeout bounds the stop of a session, which must happen even when the
// run was cancelled.
const stopTimeout = 2 * time.Minute

func stop(ctx context.Context, s Session) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), stopTimeout)
	defer cancel()
	return s.Stop(ctx)
}

// timed runs argv in s and returns the wall time of the call, seen from
// here, and the duration the backend reports. A command that does not exit
// with status 0 is an error: every workload of the benchmark must succeed
// for its time to mean anything.
func timed(ctx context.Context, s Session, argv ...string) (wall, reported time.Duration, err error) {
	start := time.Now()
	res, err := s.Run(ctx, argv)
	wall = time.Since(start)
	if err != nil {
		return 0, 0, fmt.Errorf("%s: %w", strings.Join(argv, " "), err)
	}
	if res.ExitCode != 0 || res.Killed != "" {
		why := fmt.Sprintf("exit status %d", res.ExitCode)
		if res.Killed != "" {
			why = "killed: " + res.Killed
		}
		return 0, 0, fmt.Errorf("%s: %s: %s", strings.Join(argv, " "), why, clip(strings.TrimSpace(string(res.Stderr)), 300))
	}
	return wall, res.Duration, nil
}

// measure takes every measure of one backend, filling br as it goes: when
// it returns an error, br holds what was measured before it.
func measure(ctx context.Context, sb Sandboxes, opts Options, br *Backend) (err error) {
	start := StartOptions{Image: opts.Image, Policy: benchPolicy()}
	s, err := sb.Start(ctx, br.Backend, start)
	if err != nil {
		return fmt.Errorf("start a session: %w", err)
	}
	defer func() {
		if stopErr := stop(ctx, s); stopErr != nil && err == nil {
			err = fmt.Errorf("stop the session: %w", stopErr)
		}
	}()
	info := s.Info()
	br.ImageDigest = info.ImageDigest

	// Exec in a warm session. One run first, unmeasured, to fill the caches
	// (the page cache of the image, the runtime's binary).
	if _, _, err := timed(ctx, s, "true"); err != nil {
		return err
	}
	var warm, reported []time.Duration
	for i := 0; i < opts.StartRuns; i++ {
		w, r, err := timed(ctx, s, "true")
		if err != nil {
			return err
		}
		warm, reported = append(warm, w), append(reported, r)
	}
	br.ExecWarm, br.CommandOnly = summarise(warm), summarise(reported)

	// Cold session: start, one command, stop.
	var cold []time.Duration
	for i := 0; i < opts.StartRuns; i++ {
		t0 := time.Now()
		cs, err := sb.Start(ctx, br.Backend, start)
		if err != nil {
			return fmt.Errorf("cold session %d: start: %w", i, err)
		}
		_, _, runErr := timed(ctx, cs, "true")
		stopErr := stop(ctx, cs)
		if err := errors.Join(runErr, stopErr); err != nil {
			return fmt.Errorf("cold session %d: %w", i, err)
		}
		cold = append(cold, time.Since(t0))
	}
	br.ColdSession = summarise(cold)

	base, err := prepareWorkspace(ctx, s)
	if err != nil {
		return err
	}
	if err := measureSnapshots(ctx, s, base, opts, br); err != nil {
		return err
	}
	if err := measureOverhead(ctx, s, info, opts, br); err != nil {
		return err
	}
	return measureConcurrency(ctx, sb, start, opts, br)
}

// prepareWorkspace writes the two files the later measures work with and
// freezes them in a snapshot, whose id it returns: the blob, something of a
// realistic size below the snapshots, and the seed the I/O workload copies.
//
// Both go below the snapshot on purpose. The signed record of every command
// lists what the command changed in the writable layer by walking and
// hashing every file in it, so a file left in the writable layer would be
// hashed again by each of the twenty or more commands of the overhead
// workloads. That is a cost of the record that the baseline has no
// counterpart of, and it would grow with the size of the seed instead of
// with the isolation.
func prepareWorkspace(ctx context.Context, s Session) (string, error) {
	if _, _, err := timed(ctx, s, "sh", "-c", "dd if=/dev/zero of=/workspace/blob bs=1M count=64 2>/dev/null"); err != nil {
		return "", err
	}
	if _, _, err := timed(ctx, s, "sh", "-c", fmt.Sprintf("dd if=/dev/zero of=/workspace/seed bs=1M count=%d 2>/dev/null", ioBytes>>20)); err != nil {
		return "", err
	}
	base, err := s.Snapshot(ctx)
	if err != nil {
		return "", fmt.Errorf("snapshot: %w", err)
	}
	return base, nil
}

// measureSnapshots times snapshots and the two kinds of restore, relative
// to the snapshot base that prepareWorkspace took. It leaves the session
// restored to base.
func measureSnapshots(ctx context.Context, s Session, base string, opts Options, br *Backend) error {
	br.RestoreFileCount = restoreFileCount
	var snaps, empty, files []time.Duration
	defer func() {
		br.Snapshot, br.RestoreEmpty, br.RestoreFiles = summarise(snaps), summarise(empty), summarise(files)
	}()
	for i := 0; i < opts.SnapRuns; i++ {
		if _, _, err := timed(ctx, s, "sh", "-c", fmt.Sprintf("echo %d > /workspace/n", i)); err != nil {
			return err
		}
		t0 := time.Now()
		if _, err := s.Snapshot(ctx); err != nil {
			// A backend caps the number of snapshots of a session. That is
			// not a failure of the benchmark, but the reader must know that
			// fewer were measured than asked.
			br.SnapshotNote = fmt.Sprintf("%d of the %d snapshots asked for were measured, then the backend refused another: %v", len(snaps), opts.SnapRuns, err)
			break
		}
		snaps = append(snaps, time.Since(t0))
		// The snapshot left the writable layer empty: this restore has
		// nothing to discard.
		t0 = time.Now()
		if err := s.Restore(ctx, base); err != nil {
			return fmt.Errorf("restore: %w", err)
		}
		empty = append(empty, time.Since(t0))
	}
	fill := fmt.Sprintf("i=0; while [ $i -lt %d ]; do : > /workspace/f$i; i=$((i+1)); done", restoreFileCount)
	for i := 0; i < opts.SnapRuns; i++ {
		if _, _, err := timed(ctx, s, "sh", "-c", fill); err != nil {
			return err
		}
		t0 := time.Now()
		if err := s.Restore(ctx, base); err != nil {
			return fmt.Errorf("restore after %d files: %w", restoreFileCount, err)
		}
		files = append(files, time.Since(t0))
	}
	return nil
}

// The two overhead workloads. Both are plain busybox shell, touch nothing
// under /dev, and are run word for word on both sides.
func cpuScript(loops int64) string {
	return fmt.Sprintf("i=0; while [ $i -lt %d ]; do i=$((i+1)); done", loops)
}

const ioScript = "dd if=/workspace/seed of=/workspace/bench.bin bs=1M conv=fsync 2>&1 && rm /workspace/bench.bin"

// sizeCPULoop returns the number of iterations that runs for about seconds
// in the sandbox, by the backend's own clock.
//
// A first loop of a third of a second is too short to size the real one
// from: on a cold machine it runs slow (empty caches, a processor that has
// not yet clocked up), and a loop sized from it comes out far shorter than
// asked, which would put every sample below the 5 s the record needs. That
// first loop only warms the machine and gives a rough size; a pilot of
// about a second, sized from it, gives the size that is used.
func sizeCPULoop(ctx context.Context, s Session, seconds float64) (int64, error) {
	scale := func(loops int64, took time.Duration, want float64) (int64, error) {
		if took <= 0 {
			return 0, errors.New("the backend reported no duration for a calibration loop")
		}
		return max(int64(float64(loops)*want/took.Seconds()), calibrationLoops), nil
	}
	_, took, err := timed(ctx, s, "sh", "-c", cpuScript(calibrationLoops))
	if err != nil {
		return 0, err
	}
	pilot, err := scale(calibrationLoops, took, pilotSeconds)
	if err != nil {
		return 0, err
	}
	_, took, err = timed(ctx, s, "sh", "-c", cpuScript(pilot))
	if err != nil {
		return 0, err
	}
	return scale(pilot, took, seconds)
}

// measureOverhead runs the CPU and I/O workloads in the sandbox and in the
// baseline, interleaved, so that both sides see the same machine load.
func measureOverhead(ctx context.Context, s Session, info SessionInfo, opts Options, br *Backend) error {
	loops, err := sizeCPULoop(ctx, s, opts.CPUSeconds)
	if err != nil {
		return err
	}
	cpu := cpuScript(loops)
	br.CPU.Work, br.IO.Work = loops, ioBytes

	newBaseline := opts.newBaseline
	if newBaseline == nil {
		newBaseline = func(info SessionInfo) (baselineRunner, error) {
			return NewBaseline(info.Layers, opts.IDBase, opts.IDCount, opts.StateDir, ioBytes)
		}
	}
	baseline, baseErr := newBaseline(info)
	if baseErr != nil {
		baseline = nil
		br.CPU.BaselineError, br.IO.BaselineError = baseErr.Error(), baseErr.Error()
	} else {
		defer func() {
			if err := baseline.Close(); err != nil {
				opts.logf("%s: %v", br.Backend, err)
			}
		}()
	}

	var cpuS, cpuB, ioS, ioB []time.Duration
	defer func() {
		br.CPU.Sandbox, br.CPU.Baseline = summarise(cpuS), summarise(cpuB)
		br.IO.Sandbox, br.IO.Baseline = summarise(ioS), summarise(ioB)
	}()
	// base runs one workload in the baseline and keeps its time. The first
	// failure ends the baseline of that workload: its error is kept and
	// shown, and no ratio is made from the samples taken before it.
	base := func(script string, o *Overhead, samples *[]time.Duration) {
		if baseline == nil || o.BaselineError != "" {
			return
		}
		run, err := baseline.Run(ctx, script)
		if err != nil {
			o.BaselineError = err.Error()
			return
		}
		proof := run.Proof
		br.BaselineChild = &proof
		*samples = append(*samples, run.Wall)
	}
	for i := 0; i < opts.OverheadRuns; i++ {
		w, _, err := timed(ctx, s, "sh", "-c", cpu)
		if err != nil {
			return err
		}
		cpuS = append(cpuS, w)
		base(cpu, &br.CPU, &cpuB)
		if w, _, err = timed(ctx, s, "sh", "-c", ioScript); err != nil {
			return err
		}
		ioS = append(ioS, w)
		base(ioScript, &br.IO, &ioB)
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if !opts.AllowMissingBaseline {
		for _, o := range []struct {
			name string
			o    Overhead
		}{{"CPU", br.CPU}, {"I/O", br.IO}} {
			if o.o.BaselineError != "" {
				return fmt.Errorf("the %s baseline could not be measured, so there is no ratio (-allow-missing-baseline accepts that): %s", o.name, o.o.BaselineError)
			}
		}
	}
	return nil
}

// measureConcurrency starts opts.Concurrency sessions at once, each running
// a sleep, and records how long the whole took above the sleep.
func measureConcurrency(ctx context.Context, sb Sandboxes, start StartOptions, opts Options, br *Backend) error {
	n := opts.Concurrency
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	var firstErr error
	t0 := time.Now()
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := sb.Start(ctx, br.Backend, start)
			if err == nil {
				_, _, err = timed(ctx, s, "sleep", fmt.Sprint(sleepSeconds))
				err = errors.Join(err, stop(ctx, s))
			}
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				ok++
			} else if firstErr == nil {
				firstErr = err
			}
		}()
	}
	wg.Wait()
	wall := float64(time.Since(t0).Microseconds()) / 1000
	br.Concurrency = Concurrency{Requested: n, OK: ok, WallMS: wall, SleepMS: sleepSeconds * 1000, AboveSleepMS: wall - sleepSeconds*1000}
	if err := ctx.Err(); err != nil {
		return err
	}
	if firstErr != nil {
		// The figure of a run in which sandboxes failed measures something
		// other than what was asked, so the run fails, with the figure and
		// the first error kept in the record.
		br.Concurrency.Error = firstErr.Error()
		return fmt.Errorf("concurrency: %d of %d sandboxes failed, the first with: %w", n-ok, n, firstErr)
	}
	return nil
}
