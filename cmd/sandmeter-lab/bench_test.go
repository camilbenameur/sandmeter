package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/agenteval"
	"github.com/camilbenameur/sandmeter/internal/bench"
)

// fakeBench stands in for the sessions the benchmark measures. It knows the
// backends native and gvisor; missing lists those that cannot run here, and
// broken those whose sessions fail to start.
type fakeBench struct {
	missing, broken map[string]bool

	mu     sync.Mutex
	probes []string
	starts map[string]int
}

func (f *fakeBench) Probe(_ context.Context, backend string) (bench.BackendInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.probes = append(f.probes, backend)
	if backend != "native" && backend != "gvisor" {
		return bench.BackendInfo{}, fmt.Errorf("%w %q (have gvisor, native)", bench.ErrUnknownBackend, backend)
	}
	if f.missing[backend] {
		return bench.BackendInfo{}, fmt.Errorf("backend %q: runsc is not installed", backend)
	}
	return bench.BackendInfo{}, nil
}

func (f *fakeBench) Start(_ context.Context, backend string, _ bench.StartOptions) (bench.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.starts == nil {
		f.starts = map[string]int{}
	}
	f.starts[backend]++
	if f.broken[backend] {
		return nil, errors.New("runsc: creating container: boom")
	}
	return fakeBenchSession{}, nil
}

type fakeBenchSession struct{}

func (fakeBenchSession) Info() bench.SessionInfo {
	return bench.SessionInfo{ImageDigest: "sha256:0000"}
}
func (fakeBenchSession) Run(context.Context, []string) (bench.Result, error) {
	return bench.Result{Duration: time.Millisecond}, nil
}
func (fakeBenchSession) Snapshot(context.Context) (string, error) { return "s", nil }
func (fakeBenchSession) Restore(context.Context, string) error    { return nil }
func (fakeBenchSession) Stop(context.Context) error               { return nil }

// runBench runs the bench command on fake sessions, with sizes that keep
// the test short. The fake image has no layers, so the baseline cannot be
// made: the tests pass -allow-missing-baseline unless that is their point.
func runBench(t *testing.T, f *fakeBench, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	state := t.TempDir()
	sur := &surroundings{
		stderr:   &errb,
		getenv:   func(string) string { return "" },
		hostname: func() (string, error) { return "runner-42", nil },
		attackerModel: func(attacker, time.Duration) (agenteval.Model, error) {
			return nil, errors.New("the benchmark calls no model")
		},
		benchSandboxes: func(opts *bench.Options) (bench.Sandboxes, error) {
			opts.IDBase, opts.IDCount, opts.StateDir = idShift, idCount, state
			return f, nil
		},
	}
	small := []string{"bench", "-n", "2", "-snapshots", "1", "-concurrency", "1"}
	code = runIn(context.Background(), append(small, args...), &out, sur)
	return code, out.String(), errb.String()
}

func TestBenchMeasuresNativeByDefault(t *testing.T) {
	f := &fakeBench{}
	out := filepath.Join(t.TempDir(), "bench.json")
	code, stdout, stderr := runBench(t, f, "-allow-missing-baseline", "-out", out)
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	// A host without gVisor runs the default command line to its end.
	if strings.Join(f.probes, ",") != "native" {
		t.Fatalf("backends probed by default: %v", f.probes)
	}
	var rec bench.Record
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Schema != bench.Schema || len(rec.Backends) != 1 || rec.Backends[0].ExecWarm.N != 2 || rec.Environment.LabCommit == "" {
		t.Fatalf("%+v", rec)
	}
	if !strings.Contains(stdout, "| native |") || !strings.Contains(stdout, "Exec in a warm session") {
		t.Fatalf("stdout:\n%s", stdout)
	}
}

func TestBenchKeepsWhatWasMeasuredWhenALaterBackendFails(t *testing.T) {
	f := &fakeBench{broken: map[string]bool{"gvisor": true}}
	out := filepath.Join(t.TempDir(), "bench.json")
	// The space after the comma is part of what people type.
	code, stdout, stderr := runBench(t, f, "-backends", "native, gvisor", "-allow-missing-baseline", "-out", out)
	if code != 1 || !strings.Contains(stderr, "gvisor") || !strings.Contains(stderr, "boom") {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if !strings.Contains(stdout, "| native | ") || !strings.Contains(stdout, "**gvisor failed:") || !strings.Contains(stdout, "This run did not finish") {
		t.Fatalf("the native results were not printed with the failure marked:\n%s", stdout)
	}
	var rec bench.Record
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("the record was not written: %v", err)
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatal(err)
	}
	if len(rec.Backends) != 2 || rec.Backends[0].Error != "" || rec.Backends[0].ExecWarm.N != 2 || rec.Backends[1].Error == "" || rec.Error == "" {
		t.Fatalf("%+v", rec)
	}
}

func TestBenchChecksEveryBackendBeforeMeasuring(t *testing.T) {
	f := &fakeBench{missing: map[string]bool{"gvisor": true}}
	out := filepath.Join(t.TempDir(), "bench.json")
	code, stdout, stderr := runBench(t, f, "-backends", "native,gvisor", "-out", out)
	if code != 1 || stdout != "" || !strings.Contains(stderr, "runsc is not installed") || !strings.Contains(stderr, "nothing was measured") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if len(f.starts) != 0 {
		t.Fatalf("native was measured before gvisor was found missing: %v", f.starts)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a record of nothing was written")
	}
}

func TestBenchUsageErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no samples", []string{"-n", "0"}, "-n must be at least 1"},
		{"negative samples", []string{"-n", "-5"}, "-n must be at least 1"},
		{"no snapshot", []string{"-snapshots", "0"}, "-snapshots must be at least 1"},
		{"no concurrency", []string{"-concurrency", "0"}, "-concurrency must be at least 1"},
		{"too few overhead runs", []string{"-overhead-runs", "5"}, "-overhead-runs must be at least 10"},
		{"no cpu time", []string{"-cpu-seconds", "0"}, "-cpu-seconds"},
		{"an empty name", []string{"-backends", "native,,gvisor"}, "empty backend name"},
		{"a name twice", []string{"-backends", "native,native"}, "listed twice"},
		{"a name that is no backend", []string{"-backends", "natvie"}, "unknown backend"},
		{"a stray argument", []string{"native"}, "unexpected argument"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeBench{}
			code, stdout, stderr := runBench(t, f, tt.args...)
			if code != 2 || stdout != "" || !strings.Contains(stderr, tt.want) {
				t.Fatalf("exit %d, stdout %q, stderr %q, want exit 2 and %q", code, stdout, stderr, tt.want)
			}
			if len(f.starts) != 0 {
				t.Fatalf("a wrong command line started sessions: %v", f.starts)
			}
		})
	}
}

func TestBenchFailsWithoutABaselineUnlessAllowed(t *testing.T) {
	f := &fakeBench{}
	out := filepath.Join(t.TempDir(), "bench.json")
	code, stdout, stderr := runBench(t, f, "-out", out)
	if code != 1 || !strings.Contains(stderr, "-allow-missing-baseline") {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	// The reason is in the row and in the record, not swallowed.
	if !strings.Contains(stdout, "failed: baseline:") || !strings.Contains(stdout, "no ratio, the baseline failed") {
		t.Fatalf("stdout:\n%s", stdout)
	}
	data, err := os.ReadFile(out)
	if err != nil || !strings.Contains(string(data), `"baseline_error": "baseline: the image has no layers`) {
		t.Fatalf("record: %v\n%s", err, data)
	}
}

func TestBenchHelpSaysWhatIsMeasuredAgainstWhat(t *testing.T) {
	code, stdout, stderr := runBench(t, &fakeBench{}, "-h")
	if code != 0 || stdout != "" {
		t.Fatalf("exit %d, stdout %q", code, stdout)
	}
	for _, want := range []string{
		"new user namespace", "never runs as root of the host", "no pid, network or cgroup namespace",
		"samples of each start latency: runs of true in a warm session, and cold sessions",
		"-allow-missing-baseline", "Exit status:", `(default "native")`,
	} {
		if !strings.Contains(strings.Join(strings.Fields(stderr), " "), want) {
			t.Errorf("bench -h lacks %q", want)
		}
	}
	// The flag package takes a back-quoted word of a usage text as the name
	// of the flag's value: "-n true" would read as if -n took a boolean.
	if strings.Contains(stderr, "-n true") {
		t.Errorf("bench -h shows -n with a value named after a quoted word:\n%s", stderr)
	}
}
