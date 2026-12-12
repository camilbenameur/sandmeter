package bench

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSandboxes measures nothing real: a command takes runTakes on the
// clock of the caller and reports the duration `reported`, as a backend
// whose own clock covers only part of the call.
type fakeSandboxes struct {
	versions map[string]string
	probeErr map[string]error
	// startErr decides whether the nth start (from 0) of a backend fails.
	startErr func(backend string, n int) error
	// runErr decides whether a command fails.
	runErr func(backend string, argv []string) error
	// snapshotCap is the number of snapshots a session accepts; 0 for any.
	snapshotCap int
	runTakes    time.Duration
	reported    time.Duration
	layers      []string
	// startTakes and stopTakes are how long starting and stopping a session
	// take, on the clock of the caller.
	startTakes, stopTakes time.Duration
	// loopTime, when set, is the duration the backend reports for a CPU
	// loop of that many iterations; n counts the loops run so far, from 0.
	loopTime func(loops int64, n int) time.Duration

	mu       sync.Mutex
	probes   []string
	starts   map[string]int
	stops    int
	commands []string
	// events is every call that reaches a session, in order: "run <argv>",
	// "snapshot <id>" and "restore <id>".
	events    []string
	loopCalls int
}

func (f *fakeSandboxes) event(e string) {
	f.mu.Lock()
	f.events = append(f.events, e)
	f.mu.Unlock()
}

func newFake() *fakeSandboxes {
	return &fakeSandboxes{versions: map[string]string{}, probeErr: map[string]error{}, starts: map[string]int{},
		runTakes: 3 * time.Millisecond, reported: time.Millisecond}
}

func (f *fakeSandboxes) Probe(_ context.Context, backend string) (BackendInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.probes = append(f.probes, backend)
	if err := f.probeErr[backend]; err != nil {
		return BackendInfo{}, err
	}
	return BackendInfo{Version: f.versions[backend]}, nil
}

func (f *fakeSandboxes) Start(_ context.Context, backend string, _ StartOptions) (Session, error) {
	f.mu.Lock()
	n := f.starts[backend]
	f.starts[backend]++
	f.mu.Unlock()
	if f.startErr != nil {
		if err := f.startErr(backend, n); err != nil {
			return nil, err
		}
	}
	time.Sleep(f.startTakes)
	return &fakeSession{f: f, backend: backend}, nil
}

type fakeSession struct {
	f         *fakeSandboxes
	backend   string
	snapshots int
}

func (s *fakeSession) Info() SessionInfo {
	return SessionInfo{ImageDigest: "sha256:digest-of-" + s.backend, Layers: s.f.layers}
}

func (s *fakeSession) Run(_ context.Context, argv []string) (Result, error) {
	s.f.mu.Lock()
	s.f.commands = append(s.f.commands, strings.Join(argv, " "))
	s.f.events = append(s.f.events, "run "+strings.Join(argv, " "))
	reported := s.f.reported
	if m := cpuLoop.FindStringSubmatch(strings.Join(argv, " ")); m != nil && s.f.loopTime != nil {
		loops, _ := strconv.ParseInt(m[1], 10, 64)
		reported = s.f.loopTime(loops, s.f.loopCalls)
		s.f.loopCalls++
	}
	s.f.mu.Unlock()
	if s.f.runErr != nil {
		if err := s.f.runErr(s.backend, argv); err != nil {
			return Result{}, err
		}
	}
	time.Sleep(s.f.runTakes)
	return Result{Duration: reported}, nil
}

// cpuLoop matches the CPU workload and captures its size.
var cpuLoop = regexp.MustCompile(`^sh -c i=0; while \[ \$i -lt (\d+) \]; do i=\$\(\(i\+1\)\); done$`)

func (s *fakeSession) Snapshot(context.Context) (string, error) {
	if s.f.snapshotCap > 0 && s.snapshots >= s.f.snapshotCap {
		return "", errors.New("too many snapshots")
	}
	s.snapshots++
	id := fmt.Sprintf("snap-%d", s.snapshots)
	s.f.event("snapshot " + id)
	return id, nil
}

func (s *fakeSession) Restore(_ context.Context, id string) error {
	s.f.event("restore " + id)
	return nil
}

func (s *fakeSession) Stop(context.Context) error {
	time.Sleep(s.f.stopTakes)
	s.f.mu.Lock()
	s.f.stops++
	s.f.mu.Unlock()
	return nil
}

// fakeBaseline answers every script after `takes`, or with an error.
type fakeBaseline struct {
	takes  time.Duration
	err    func(script string) error
	closed bool
}

func (b *fakeBaseline) Run(_ context.Context, script string) (BaselineRun, error) {
	if b.err != nil {
		if err := b.err(script); err != nil {
			return BaselineRun{}, err
		}
	}
	return BaselineRun{Wall: b.takes, Proof: BaselineProof{HostUID: 100000, HostGID: 100000, UIDMap: "0 100000 65536"}}, nil
}

func (b *fakeBaseline) Close() error { b.closed = true; return nil }

// options returns small, valid options whose baseline is base.
func options(base *fakeBaseline, backends ...string) Options {
	return Options{
		Image: "example.test/image@sha256:1234", Backends: backends,
		StartRuns: 3, SnapRuns: 2, Concurrency: 2, OverheadRuns: MinOverheadRuns, CPUSeconds: 6,
		Build:       Build{Version: "v0.0.0-test", Commit: "0123456789abcdef0123"},
		Now:         func() time.Time { return time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC) },
		newBaseline: func(SessionInfo) (baselineRunner, error) { return base, nil },
	}
}

func TestRunMeasuresEveryRow(t *testing.T) {
	f := newFake()
	f.versions["native"] = ""
	base := &fakeBaseline{takes: 2 * time.Millisecond}
	rec, err := Run(context.Background(), f, options(base, "native"))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Schema != "sandmeter.bench/v1" || len(rec.Backends) != 1 || rec.Error != "" {
		t.Fatalf("%+v", rec)
	}
	b := rec.Backends[0]
	for name, m := range map[string]Measure{
		"exec warm": b.ExecWarm, "cold": b.ColdSession, "command only": b.CommandOnly,
		"snapshot": b.Snapshot, "restore empty": b.RestoreEmpty, "restore files": b.RestoreFiles,
		"cpu sandbox": b.CPU.Sandbox, "cpu baseline": b.CPU.Baseline, "io sandbox": b.IO.Sandbox, "io baseline": b.IO.Baseline,
	} {
		if m.N == 0 || len(m.Samples) != m.N {
			t.Errorf("%s: n=%d with %d samples", name, m.N, len(m.Samples))
		}
	}
	if b.ExecWarm.N != 3 || b.ColdSession.N != 3 || b.Snapshot.N != 2 || b.RestoreFiles.N != 2 || b.CPU.Sandbox.N != MinOverheadRuns || b.IO.Baseline.N != MinOverheadRuns {
		t.Errorf("sample counts: warm %d cold %d snapshot %d restore %d cpu %d io baseline %d",
			b.ExecWarm.N, b.ColdSession.N, b.Snapshot.N, b.RestoreFiles.N, b.CPU.Sandbox.N, b.IO.Baseline.N)
	}
	if b.ImageDigest != "sha256:digest-of-native" || b.BaselineChild == nil || b.BaselineChild.HostUID != 100000 {
		t.Errorf("digest %q, baseline child %+v", b.ImageDigest, b.BaselineChild)
	}
	if b.Concurrency.Requested != 2 || b.Concurrency.OK != 2 || b.Concurrency.SleepMS != 2000 || b.Concurrency.AboveSleepMS != b.Concurrency.WallMS-2000 {
		t.Errorf("concurrency %+v", b.Concurrency)
	}
	if !base.closed {
		t.Error("the baseline was not closed")
	}
	// Every session that was started was stopped: the warm one, three cold
	// ones and two concurrent ones.
	if f.starts["native"] != 6 || f.stops != 6 {
		t.Errorf("%d sessions started, %d stopped", f.starts["native"], f.stops)
	}
}

func TestStartLatencyIsHostSideWallTimeIncludingTheReceipt(t *testing.T) {
	// The call takes 5 ms on the caller's clock (the command, then the
	// teardown and the signed record); the backend's own clock says 1 ms.
	f := newFake()
	f.runTakes, f.reported = 5*time.Millisecond, time.Millisecond
	rec, err := Run(context.Background(), f, options(&fakeBaseline{takes: time.Millisecond}, "native"))
	if err != nil {
		t.Fatal(err)
	}
	b := rec.Backends[0]
	if b.ExecWarm.Min < 5 {
		t.Errorf("exec in a warm session: min %.2f ms, below the 5 ms the call takes: it is not measured around the call", b.ExecWarm.Min)
	}
	if b.ColdSession.Min < 5 {
		t.Errorf("cold session: min %.2f ms, below the run it contains", b.ColdSession.Min)
	}
	if b.CommandOnly.Min != 1 || b.CommandOnly.Max != 1 {
		t.Errorf("command only: %.2f to %.2f ms, want the backend's own 1 ms", b.CommandOnly.Min, b.CommandOnly.Max)
	}
	// The overhead workloads are timed the same way on the sandbox side.
	if b.CPU.Sandbox.Min < 5 || b.IO.Sandbox.Min < 5 {
		t.Errorf("overhead, sandbox side: %.2f and %.2f ms", b.CPU.Sandbox.Min, b.IO.Sandbox.Min)
	}
	md := rec.Markdown()
	for _, want := range []string{
		"Exec in a warm session p50 / p90 / p99", "Cold session p50 / p90 / p99", "Command only, as reported by the backend p50",
		"the signed record of the command included", "start a session, run `true` once, stop the session",
		"one command in a session that is already started",
		"includes that command's signed record",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("the rendered record lacks %q", want)
		}
	}
	for _, old := range []string{"fresh sandbox", "chroot", "includes one sandbox start", "its teardown and its record"} {
		if strings.Contains(md, old) {
			t.Errorf("the rendered record still says %q", old)
		}
	}
}

func TestCPULoopIsSizedFromTheCalibration(t *testing.T) {
	// A loop takes a microsecond per iteration: 6 s need 6 million.
	f := newFake()
	f.loopTime = func(loops int64, _ int) time.Duration { return time.Duration(loops) * time.Microsecond }
	rec, err := Run(context.Background(), f, options(&fakeBaseline{takes: time.Millisecond}, "native"))
	if err != nil {
		t.Fatal(err)
	}
	if got := rec.Backends[0].CPU.Work; got != 6_000_000 {
		t.Fatalf("%d loops", got)
	}
	want := cpuScript(6_000_000)
	n := 0
	for _, c := range f.commands {
		if c == "sh -c "+want {
			n++
		}
	}
	if n != MinOverheadRuns {
		t.Fatalf("the sized loop ran %d times in the sandbox, want %d", n, MinOverheadRuns)
	}
	// Neither measured workload depends on /dev: the baseline has none.
	for _, script := range []string{want, ioScript} {
		if strings.Contains(script, "/dev/") {
			t.Errorf("workload reads or writes under /dev: %s", script)
		}
	}
	if rec.Backends[0].IO.Work != 128<<20 || rec.Settings.IOBytes != 128<<20 {
		t.Errorf("io work %d", rec.Backends[0].IO.Work)
	}
}

func TestPartialResultsWhenASecondBackendFails(t *testing.T) {
	f := newFake()
	f.runErr = func(backend string, argv []string) error {
		// gvisor measures its start latency, then breaks on the snapshots.
		if backend == "gvisor" && strings.Contains(strings.Join(argv, " "), "/workspace/blob") {
			return errors.New("runsc: sandbox is gone")
		}
		return nil
	}
	rec, err := Run(context.Background(), f, options(&fakeBaseline{takes: time.Millisecond}, "native", "gvisor", "third"))
	if err == nil || !strings.Contains(err.Error(), "gvisor") || !strings.Contains(err.Error(), "sandbox is gone") {
		t.Fatalf("error %v", err)
	}
	if len(rec.Backends) != 2 {
		t.Fatalf("%d backends in the record, want the finished one and the failed one", len(rec.Backends))
	}
	native, gv := rec.Backends[0], rec.Backends[1]
	if native.Error != "" || native.ExecWarm.N != 3 || native.IO.Baseline.N != MinOverheadRuns || native.Concurrency.OK != 2 {
		t.Errorf("the backend measured before the failure is not whole: %+v", native)
	}
	if !strings.Contains(gv.Error, "sandbox is gone") || gv.ExecWarm.N != 3 || gv.ColdSession.N != 3 || gv.Snapshot.N != 0 || gv.CPU.Sandbox.N != 0 {
		t.Errorf("the failed backend: error %q, warm %d, cold %d, snapshot %d, cpu %d", gv.Error, gv.ExecWarm.N, gv.ColdSession.N, gv.Snapshot.N, gv.CPU.Sandbox.N)
	}
	if !strings.Contains(rec.Error, "gvisor") || !strings.Contains(rec.Error, "not measured: third") {
		t.Errorf("record error %q", rec.Error)
	}
	// The record still encodes, with empty lists for what was not measured.
	data, jerr := json.Marshal(rec)
	if jerr != nil {
		t.Fatal(jerr)
	}
	if strings.Contains(string(data), `"samples_ms":null`) {
		t.Error("a measure that was not taken encodes as null")
	}
	md := rec.Markdown()
	if !strings.Contains(md, "**This run did not finish") || !strings.Contains(md, "**gvisor failed: ") || !strings.Contains(md, "runsc: sandbox is gone.**") || !strings.Contains(md, "| native |") {
		t.Errorf("rendered:\n%s", md)
	}
	// The session of the failed backend was stopped all the same.
	if f.stops != f.starts["native"]+f.starts["gvisor"] {
		t.Errorf("%d started, %d stopped", f.starts["native"]+f.starts["gvisor"], f.stops)
	}
}

func TestEveryBackendIsProbedBeforeAnythingIsMeasured(t *testing.T) {
	f := newFake()
	f.probeErr["gvisor"] = errors.New("backend \"gvisor\": runsc is not installed")
	rec, err := Run(context.Background(), f, options(&fakeBaseline{}, "native", "gvisor"))
	if err == nil || !strings.Contains(err.Error(), "runsc is not installed") || !strings.Contains(err.Error(), "nothing was measured") {
		t.Fatalf("error %v", err)
	}
	if len(rec.Backends) != 0 || len(f.starts) != 0 || len(f.commands) != 0 {
		t.Fatalf("native was measured before gvisor was found missing: %d backends, starts %v", len(rec.Backends), f.starts)
	}
	if strings.Join(f.probes, ",") != "native,gvisor" {
		t.Fatalf("probes %v", f.probes)
	}
	// A name that is no backend is told apart, for the command line.
	f = newFake()
	f.probeErr["natvie"] = fmt.Errorf("%w %q", ErrUnknownBackend, "natvie")
	if _, err := Run(context.Background(), f, options(&fakeBaseline{}, "natvie")); !errors.Is(err, ErrUnknownBackend) {
		t.Fatalf("error %v", err)
	}
}

func TestOptionsValidate(t *testing.T) {
	valid := func() Options { return options(&fakeBaseline{}, "native") }
	o := valid()
	o.Backends = []string{" native", "gvisor "}
	if err := o.Validate(); err != nil || strings.Join(o.Backends, ",") != "native,gvisor" {
		t.Fatalf("names are trimmed: %v %q", err, o.Backends)
	}
	tests := map[string]func(*Options){
		"an empty backend name": func(o *Options) { o.Backends = []string{"native", " "} },
		"listed twice":          func(o *Options) { o.Backends = []string{"native", "native "} },
		"no backend":            func(o *Options) { o.Backends = nil },
		"-n must be":            func(o *Options) { o.StartRuns = 0 },
		"-snapshots must be":    func(o *Options) { o.SnapRuns = -1 },
		"-concurrency must be":  func(o *Options) { o.Concurrency = 0 },
		"-overhead-runs":        func(o *Options) { o.OverheadRuns = MinOverheadRuns - 1 },
		"-cpu-seconds":          func(o *Options) { o.CPUSeconds = 0 },
		"at most 30":            func(o *Options) { o.CPUSeconds = 31 },
		"no image":              func(o *Options) { o.Image = "" },
	}
	for want, change := range tests {
		o := valid()
		change(&o)
		if err := o.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v", want, err)
		}
		// And nothing is probed or started on such options.
		f := newFake()
		if _, err := Run(context.Background(), f, o); err == nil || len(f.probes) != 0 {
			t.Errorf("%s: Run went ahead (error %v, probes %v)", want, err, f.probes)
		}
	}
}

func TestBaselineErrorSurfacesInTheRowAndFailsTheRun(t *testing.T) {
	f := newFake()
	base := &fakeBaseline{takes: time.Millisecond, err: func(script string) error {
		if script == ioScript {
			return errors.New("dd: can't open '/workspace/seed': No such file or directory")
		}
		return nil
	}}
	rec, err := Run(context.Background(), f, options(base, "native"))
	if err == nil || !strings.Contains(err.Error(), "I/O baseline") || !strings.Contains(err.Error(), "-allow-missing-baseline") {
		t.Fatalf("a missing baseline must fail the run: %v", err)
	}
	b := rec.Backends[0]
	if !strings.Contains(b.IO.BaselineError, "can't open '/workspace/seed'") || b.IO.Baseline.N != 0 || b.IO.Sandbox.N != MinOverheadRuns {
		t.Errorf("io %+v", b.IO)
	}
	if _, ok := b.IO.Ratio(); ok {
		t.Error("a ratio was made from a failed baseline")
	}
	if _, ok := b.CPU.Ratio(); !ok || b.CPU.BaselineError != "" {
		t.Errorf("the CPU baseline did not fail and has no ratio: %+v", b.CPU)
	}
	md := rec.Markdown()
	if !strings.Contains(md, "failed: dd: can't open '/workspace/seed'") || !strings.Contains(md, "no ratio, the baseline failed") {
		t.Errorf("the error is not in the rendered row:\n%s", md)
	}

	// With the flag the run succeeds, and still says what is missing.
	o := options(base, "native")
	o.AllowMissingBaseline = true
	rec, err = Run(context.Background(), newFake(), o)
	if err != nil || rec.Backends[0].IO.BaselineError == "" || rec.Backends[0].Error != "" {
		t.Fatalf("error %v, record %+v", err, rec.Backends[0].IO)
	}

	// A baseline that cannot even be set up is the same case, on both rows.
	o = options(nil, "native")
	o.newBaseline = func(SessionInfo) (baselineRunner, error) {
		return nil, errors.New("baseline: user namespaces are disabled")
	}
	rec, err = Run(context.Background(), newFake(), o)
	if err == nil || rec.Backends[0].CPU.BaselineError == "" || rec.Backends[0].IO.BaselineError == "" || rec.Backends[0].CPU.Sandbox.N != MinOverheadRuns {
		t.Fatalf("error %v, cpu %+v", err, rec.Backends[0].CPU)
	}
}

func TestRealBaselineOfAnImageWithoutLayersIsAnErrorNotACrash(t *testing.T) {
	// The fake sessions report no layers, and the real baseline is used.
	o := options(nil, "native")
	o.newBaseline = nil
	o.StateDir = t.TempDir()
	o.AllowMissingBaseline = true
	rec, err := Run(context.Background(), newFake(), o)
	if err != nil {
		t.Fatal(err)
	}
	if b := rec.Backends[0]; !strings.Contains(b.CPU.BaselineError, "no layers") || b.BaselineChild != nil {
		t.Fatalf("%+v", b.CPU)
	}
	if left, _ := os.ReadDir(o.StateDir); len(left) != 0 {
		t.Fatalf("left in the state directory: %v", left)
	}
}

func TestSnapshotCapIsReportedNotHidden(t *testing.T) {
	f := newFake()
	f.snapshotCap = 3 // the base snapshot and two more
	o := options(&fakeBaseline{takes: time.Millisecond}, "native")
	o.SnapRuns = 5
	rec, err := Run(context.Background(), f, o)
	if err != nil {
		t.Fatal(err)
	}
	b := rec.Backends[0]
	if b.Snapshot.N != 2 || b.RestoreEmpty.N != 2 || b.RestoreFiles.N != 5 || !strings.Contains(b.SnapshotNote, "2 of the 5 snapshots") {
		t.Fatalf("snapshot n=%d, note %q", b.Snapshot.N, b.SnapshotNote)
	}
	md := rec.Markdown()
	if !strings.Contains(md, "native 2 snapshots, 2 and 5 restores") || !strings.Contains(md, "2 of the 5 snapshots asked for were measured") {
		t.Fatalf("rendered:\n%s", md)
	}
}

func TestColdSessionIsStartRunAndStop(t *testing.T) {
	// Start, run and stop take 20, 5 and 25 ms. The cold session is all
	// three; the warm exec is the run alone.
	f := newFake()
	f.startTakes, f.runTakes, f.stopTakes = 20*time.Millisecond, 5*time.Millisecond, 25*time.Millisecond
	rec, err := Run(context.Background(), f, options(&fakeBaseline{takes: time.Millisecond}, "native"))
	if err != nil {
		t.Fatal(err)
	}
	b := rec.Backends[0]
	if b.ColdSession.Min < 50 {
		t.Errorf("cold session: min %.2f ms, below the 50 ms of start, run and stop: the clock does not cover all three", b.ColdSession.Min)
	}
	if b.ExecWarm.Min < 5 || b.ExecWarm.Min >= 20 {
		t.Errorf("warm exec: min %.2f ms, want the 5 ms of the run, with neither the start (20 ms) nor the stop (25 ms)", b.ExecWarm.Min)
	}
}

func TestSeedIsFrozenBelowASnapshotBeforeAnyWorkloadRuns(t *testing.T) {
	// A file left in the writable layer is hashed by the record of every
	// command that follows: the seed must be below a snapshot before the
	// first CPU or I/O sample.
	f := newFake()
	f.loopTime = func(loops int64, _ int) time.Duration { return time.Duration(loops) * time.Microsecond }
	if _, err := Run(context.Background(), f, options(&fakeBaseline{takes: time.Millisecond}, "native")); err != nil {
		t.Fatal(err)
	}
	seed, workload := -1, -1
	for i, e := range f.events {
		switch {
		case seed < 0 && strings.Contains(e, "of=/workspace/seed"):
			seed = i
		case workload < 0 && (strings.HasSuffix(e, "-lt 6000000 ]; do i=$((i+1)); done") || strings.HasSuffix(e, ioScript)):
			workload = i
		}
	}
	if seed < 0 || workload < 0 {
		t.Fatalf("seed at %d, first workload at %d in %q", seed, workload, f.events)
	}
	// Replay what happens to the seed: a snapshot taken after it holds it;
	// going back to a snapshot taken before it, or to none, loses it.
	snapAt := map[string]int{}
	frozen := false
	for i, e := range f.events[:workload] {
		id := strings.TrimPrefix(strings.TrimPrefix(e, "snapshot "), "restore ")
		switch {
		case strings.HasPrefix(e, "snapshot "):
			snapAt[id] = i
			frozen = i > seed
		case strings.HasPrefix(e, "restore ") && i > seed:
			at, known := snapAt[id]
			frozen = known && at > seed
		}
	}
	if !frozen {
		t.Errorf("no snapshot between the creation of the seed and the first workload: %q", f.events[seed:workload+1])
	}
}

func TestCPULoopIsNotSizedFromASlowFirstSample(t *testing.T) {
	// The first loop runs at a third of the speed of the rest, as on a
	// machine that has not clocked up yet. A loop sized from it alone would
	// come out three times too short.
	f := newFake()
	f.loopTime = func(loops int64, n int) time.Duration {
		d := time.Duration(loops) * time.Microsecond
		if n == 0 {
			d *= 3
		}
		return d
	}
	rec, err := Run(context.Background(), f, options(&fakeBaseline{takes: time.Millisecond}, "native"))
	if err != nil {
		t.Fatal(err)
	}
	if got := rec.Backends[0].CPU.Work; got < 5_900_000 || got > 6_100_000 {
		t.Fatalf("the loop has %d iterations, want about 6 million (6 s at 1 microsecond each)", got)
	}
}

func TestRestoreAfterFilesFollowsTheFilesBeingCreated(t *testing.T) {
	f := newFake()
	o := options(&fakeBaseline{takes: time.Millisecond}, "native")
	if _, err := Run(context.Background(), f, o); err != nil {
		t.Fatal(err)
	}
	filled := 0
	for i, e := range f.events {
		if !strings.HasPrefix(e, "restore ") || i == 0 {
			continue
		}
		if prev := f.events[i-1]; strings.HasPrefix(prev, "run ") && strings.Contains(prev, "-lt 1000 ") && strings.Contains(prev, ": > /workspace/f$i") {
			filled++
		}
	}
	if filled != o.SnapRuns {
		t.Errorf("%d restores directly follow the command that creates %d files, want %d: the row would be a second best case", filled, restoreFileCount, o.SnapRuns)
	}
}

func TestConcurrencyFailuresAreRecordedAndFailTheRun(t *testing.T) {
	for _, tc := range []struct {
		name   string
		failed func(n int) bool
		ok     int
	}{
		{"every sandbox", func(n int) bool { return n >= 4 }, 0},
		{"one sandbox", func(n int) bool { return n == 4 }, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			// Start 0 is the warm session, 1 to 3 the cold ones, the rest
			// are the concurrent sandboxes.
			f.startErr = func(_ string, n int) error {
				if tc.failed(n) {
					return errors.New("cgroup: no space left on device")
				}
				return nil
			}
			rec, err := Run(context.Background(), f, options(&fakeBaseline{takes: time.Millisecond}, "native"))
			if err == nil || !strings.Contains(err.Error(), "concurrency") || !strings.Contains(err.Error(), "no space left on device") {
				t.Fatalf("a run in which sandboxes failed to start must fail: %v", err)
			}
			b := rec.Backends[0]
			if c := b.Concurrency; c.Requested != 2 || c.OK != tc.ok || !strings.Contains(c.Error, "no space left on device") {
				t.Errorf("concurrency %+v", c)
			}
			if !strings.Contains(b.Error, "concurrency") || !strings.Contains(rec.Error, "no space left on device") {
				t.Errorf("backend error %q, record error %q", b.Error, rec.Error)
			}
			if md := rec.Markdown(); !strings.Contains(md, fmt.Sprintf("%d of 2 ok", tc.ok)) || !strings.Contains(md, "first error: cgroup: no space left on device") {
				t.Errorf("the cell does not show the failure:\n%s", md)
			}
			// What was measured before is still there.
			if b.ExecWarm.N == 0 || b.CPU.Sandbox.N != MinOverheadRuns {
				t.Errorf("the earlier measures were lost: %+v", b.ExecWarm)
			}
		})
	}
}
