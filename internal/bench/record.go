package bench

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Schema is the schema string of the records this package writes.
const Schema = "sandmeter.bench/v1"

// Record is a full benchmark run: what was measured, on what, by what. It
// holds every sample, so that any figure printed from it can be recomputed,
// and it does not name the machine.
type Record struct {
	Schema string    `json:"schema"`
	Date   time.Time `json:"date"`
	// Image is the image reference the sandboxes were started from; each
	// backend records the digest it resolved to.
	Image       string      `json:"image"`
	Environment Environment `json:"environment"`
	Settings    Settings    `json:"settings"`
	Backends    []Backend   `json:"backends"`
	// Error is set when the run stopped before its end. What was measured
	// until then is in Backends, and the backend that failed says why.
	Error string `json:"error,omitempty"`
}

// Environment describes the machine and the program, without naming the
// machine: numbers from different machines are not comparable, and a reader
// needs to know which kind of machine these came from, not which one.
type Environment struct {
	CPUModel string `json:"cpu_model"`
	VCPUs    int    `json:"vcpus"`
	MemoryMB int64  `json:"memory_mb"`
	Kernel   string `json:"kernel"`
	Arch     string `json:"arch"`
	// GoVersion is the Go release the lab was built with.
	GoVersion  string `json:"go_version"`
	LabVersion string `json:"lab_version"`
	LabCommit  string `json:"lab_commit"`
	// StateFilesystem is the type of the filesystem that holds the state
	// directory, on which every writable layer lives.
	StateFilesystem string `json:"state_filesystem"`
}

// Settings are the sizes of the run.
type Settings struct {
	// StartRuns is the number of samples of each start latency.
	StartRuns int `json:"start_runs"`
	// SnapshotRuns is the number of snapshot and restore cycles asked for.
	SnapshotRuns int `json:"snapshot_runs"`
	// Concurrency is the number of sandboxes started at once.
	Concurrency int `json:"concurrency"`
	// OverheadRuns is the number of samples of each overhead workload, on
	// each side.
	OverheadRuns int `json:"overhead_runs"`
	// CPUSeconds is how long the CPU loop was sized to run.
	CPUSeconds float64 `json:"cpu_seconds"`
	// IOBytes is the size of the file the I/O workload copies.
	IOBytes int64 `json:"io_bytes"`
	// SleepSeconds is how long each sandbox of the concurrency measure
	// sleeps.
	SleepSeconds float64 `json:"sleep_seconds"`
}

// Measure is one measured duration: its samples in milliseconds, in the
// order they were taken, and their summary. Percentiles are nearest-rank:
// every one of them is a sample that was observed.
type Measure struct {
	N    int     `json:"n"`
	Min  float64 `json:"min_ms"`
	P50  float64 `json:"p50_ms"`
	P90  float64 `json:"p90_ms"`
	P99  float64 `json:"p99_ms"`
	Max  float64 `json:"max_ms"`
	Mean float64 `json:"mean_ms"`
	// Samples is never null: a measure that was not taken has none.
	Samples []float64 `json:"samples_ms"`
}

// summarise builds a Measure from durations.
func summarise(ds []time.Duration) Measure {
	samples := make([]float64, len(ds))
	for i, d := range ds {
		samples[i] = float64(d.Microseconds()) / 1000
	}
	return summariseMS(samples)
}

// summariseMS builds a Measure from samples in milliseconds, which it keeps
// in the order given.
func summariseMS(samples []float64) Measure {
	m := Measure{N: len(samples), Samples: append([]float64{}, samples...)}
	if len(samples) == 0 {
		return m
	}
	sum := 0.0
	for _, s := range samples {
		sum += s
	}
	sorted := append([]float64(nil), samples...)
	sort.Float64s(sorted)
	q := func(p float64) float64 {
		// Nearest rank: the smallest sample with at least p of the samples
		// at or below it. No interpolation.
		i := int(p*float64(len(sorted))+0.999999) - 1
		return sorted[min(max(i, 0), len(sorted)-1)]
	}
	m.Min, m.Max, m.Mean = sorted[0], sorted[len(sorted)-1], sum/float64(len(sorted))
	m.P50, m.P90, m.P99 = q(0.5), q(0.9), q(0.99)
	return m
}

// Backend holds the measures of one backend.
type Backend struct {
	Backend string `json:"backend"`
	// Version is the version of the runtime the backend wraps, if any.
	Version     string `json:"version,omitempty"`
	ImageDigest string `json:"image_digest"`
	// Error is set when the backend failed part-way. The measures taken
	// before the failure are kept; those after it have no samples.
	Error string `json:"error,omitempty"`

	// ExecWarm is the wall time, seen from the host, of running "true" in a
	// session that is already started: from the call that asks for the
	// command to its return, the signed record of the command included.
	ExecWarm Measure `json:"exec_warm_session"`
	// ColdSession is the wall time, seen from the host, of a whole session
	// that runs "true" once: start, run (record included), stop.
	ColdSession Measure `json:"cold_session"`
	// CommandOnly is the duration the backend itself reports for the same
	// commands as ExecWarm. It covers the command and nothing around it:
	// not the set-up before, not the teardown and the record after.
	CommandOnly Measure `json:"command_only_backend_reported"`

	// Snapshot is the time to freeze the writable layer after one small
	// write. Its N is the number of snapshots that were taken, which is
	// lower than asked when the backend's chain of snapshots is full;
	// SnapshotNote then says so.
	Snapshot     Measure `json:"snapshot"`
	SnapshotNote string  `json:"snapshot_note,omitempty"`
	// RestoreEmpty is the time to go back to a snapshot when nothing was
	// written since: the best case.
	RestoreEmpty Measure `json:"restore_empty_layer"`
	// RestoreFiles is the time to go back to a snapshot after a command
	// created RestoreFileCount files.
	RestoreFiles     Measure `json:"restore_after_files"`
	RestoreFileCount int     `json:"restore_file_count"`

	// CPU and IO compare a workload in the sandbox with the same workload
	// in the baseline (see Baseline).
	CPU Overhead `json:"cpu"`
	IO  Overhead `json:"io"`
	// BaselineChild says under which identity the baseline ran.
	BaselineChild *BaselineProof `json:"baseline_child,omitempty"`

	Concurrency Concurrency `json:"concurrency"`
}

// Overhead is one workload measured on both sides, from the host: the wall
// time of the call that runs it in a session that is already started (which
// includes that command's signed record and no sandbox start), and the wall
// time of the baseline child that runs the same script (which includes
// starting the child and mounting its root).
type Overhead struct {
	// Work sizes the workload: loop iterations for CPU, bytes for IO.
	Work     int64   `json:"work"`
	Sandbox  Measure `json:"sandbox"`
	Baseline Measure `json:"baseline"`
	// BaselineError says why the baseline has no samples, or fewer than the
	// sandbox. A ratio is printed only from a complete baseline.
	BaselineError string `json:"baseline_error,omitempty"`
}

// Ratio returns the ratio of the medians, sandbox over baseline, and false
// when either side has no sample or the baseline failed.
func (o Overhead) Ratio() (float64, bool) {
	if o.BaselineError != "" || o.Sandbox.N == 0 || o.Baseline.N == 0 || o.Baseline.P50 <= 0 {
		return 0, false
	}
	return o.Sandbox.P50 / o.Baseline.P50, true
}

// Concurrency is the measure of sandboxes running at once: each sleeps for
// SleepMS, so the information is in what the whole took above that.
type Concurrency struct {
	Requested int `json:"requested"`
	OK        int `json:"ok"`
	// WallMS is the wall time from the first start to the last stop.
	WallMS  float64 `json:"wall_ms"`
	SleepMS float64 `json:"sleep_ms"`
	// AboveSleepMS is WallMS less the sleep: what starting, running and
	// stopping that many sandboxes at once cost.
	AboveSleepMS float64 `json:"above_sleep_ms"`
	// Error is the first failure, if any sandbox failed.
	Error string `json:"error,omitempty"`
}

// minCPUSeconds is the shortest CPU loop whose ratio is printed without a
// warning: below it, the cost of starting a sandbox is a visible share of
// the sandbox side.
const minCPUSeconds = 5.0

// Markdown renders the record: the machine, two tables, and under them the
// exact definition of every column.
func (r Record) Markdown() string {
	var b strings.Builder
	e := r.Environment
	fmt.Fprintf(&b, "Machine: %s, %d vCPU, %d MB RAM, %s, kernel %s, state directory on %s. Go %s, lab %s (commit %s). Image `%s`. %s.\n",
		e.CPUModel, e.VCPUs, e.MemoryMB, e.Arch, e.Kernel, e.StateFilesystem, strings.TrimPrefix(e.GoVersion, "go"),
		e.LabVersion, shortCommit(e.LabCommit), r.Image, r.Date.UTC().Format("2006-01-02"))
	if r.Error != "" {
		fmt.Fprintf(&b, "\n**This run did not finish: %s.** The figures below are what was measured before it stopped.\n", oneLine(r.Error))
	}

	fmt.Fprintf(&b, "\n| Backend | Exec in a warm session p50 / p90 / p99 | Cold session p50 / p90 / p99 | Command only, as reported by the backend p50 | Snapshot p50 | Restore, empty layer p50 | Restore after %s files p50 | Concurrent sandboxes |\n", thousands(r.restoreFiles()))
	fmt.Fprintf(&b, "|---|---|---|---|---|---|---|---|\n")
	for _, x := range r.Backends {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s |\n", backendName(x),
			triple(x.ExecWarm), triple(x.ColdSession), single(x.CommandOnly),
			single(x.Snapshot), single(x.RestoreEmpty), single(x.RestoreFiles), concurrency(x.Concurrency))
	}

	fmt.Fprintf(&b, "\n| Backend | CPU loop in the sandbox, min / median / max | CPU loop in the baseline, min / median / max | Ratio of medians | Copy of %d MiB with fsync in the sandbox, min / median / max | In the baseline, min / median / max | Ratio of medians |\n", r.Settings.IOBytes>>20)
	fmt.Fprintf(&b, "|---|---|---|---|---|---|---|\n")
	for _, x := range r.Backends {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s |\n", backendName(x),
			spread(x.CPU.Sandbox), baselineSpread(x.CPU), ratio(x.CPU), spread(x.IO.Sandbox), baselineSpread(x.IO), ratio(x.IO))
	}

	fmt.Fprintf(&b, "\nEvery time is wall time measured on the host, in the program that asks for the sandbox. Percentiles are nearest-rank: each is a sample that was observed.\n\n")
	fmt.Fprintf(&b, "- **Exec in a warm session**: one run of `true` in a session that is already started, from the call to its return, the signed record of the command included. n=%d per backend.\n", r.Settings.StartRuns)
	fmt.Fprintf(&b, "- **Cold session**: start a session, run `true` once, stop the session. n=%d per backend.\n", r.Settings.StartRuns)
	fmt.Fprintf(&b, "- **Command only, as reported by the backend**: the duration the backend itself reports for the commands of the first column. It leaves out what the backend does before the command starts and after it ends, and the record; it is here to show how much of the first column is not the command.\n")
	fmt.Fprintf(&b, "- **Snapshot**: freeze the writable layer after one small write. **Restore, empty layer**: go back to a snapshot when nothing was written since, the best case. **Restore after files**: the same after a command created that many files. Samples per backend: %s.\n", r.snapshotCounts())
	fmt.Fprintf(&b, "- **Concurrent sandboxes**: %d sessions started at once, each running `sleep %g`; the figure is the wall time of the whole above the %g s of sleep.\n", r.Settings.Concurrency, r.Settings.SleepSeconds, r.Settings.SleepSeconds)
	fmt.Fprintf(&b, "- **CPU loop**: a shell counting loop sized to run about %g s, n=%d on each side. The sandbox side is one command in a session that is already started, so its wall time includes that command's signed record (compare the warm exec p50 in the first table) and no sandbox start; the baseline side includes starting its child and mounting its root.%s\n",
		r.Settings.CPUSeconds, r.Settings.OverheadRuns, r.shortCPUWarning())
	fmt.Fprintf(&b, "- **Copy with fsync**: `dd conv=fsync` of a %d MiB file created beforehand, to the writable layer, n=%d on each side. The sandbox side includes the signed record of the command; the file being copied sits in a snapshot, so the record does not hash it again.\n", r.Settings.IOBytes>>20, r.Settings.OverheadRuns)
	fmt.Fprintf(&b, "- **Baseline**: %s\n", BaselineDescription)
	for _, x := range r.Backends {
		if x.Error != "" {
			fmt.Fprintf(&b, "\n**%s failed: %s.** Its row holds what was measured before the failure.\n", x.Backend, oneLine(x.Error))
		}
		for _, o := range []struct {
			name string
			o    Overhead
		}{{"CPU loop", x.CPU}, {"copy with fsync", x.IO}} {
			if o.o.BaselineError != "" {
				fmt.Fprintf(&b, "\n%s, %s: no ratio, the baseline failed: %s.\n", x.Backend, o.name, oneLine(o.o.BaselineError))
			}
		}
		if x.SnapshotNote != "" {
			fmt.Fprintf(&b, "\n%s: %s.\n", x.Backend, oneLine(x.SnapshotNote))
		}
	}
	return b.String()
}

func (r Record) restoreFiles() int {
	for _, x := range r.Backends {
		if x.RestoreFileCount > 0 {
			return x.RestoreFileCount
		}
	}
	return restoreFileCount
}

func (r Record) snapshotCounts() string {
	var parts []string
	for _, x := range r.Backends {
		parts = append(parts, fmt.Sprintf("%s %d snapshots, %d and %d restores", x.Backend, x.Snapshot.N, x.RestoreEmpty.N, x.RestoreFiles.N))
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "; ")
}

// shortCPUWarning says so when the CPU loop ran for less than the time that
// makes the start of a sandbox a negligible share of it.
func (r Record) shortCPUWarning() string {
	for _, x := range r.Backends {
		if x.CPU.Sandbox.N > 0 && x.CPU.Sandbox.Min < minCPUSeconds*1000 {
			return fmt.Sprintf(" **The loop ran for less than %g s here: the start of the sandbox is a visible part of the ratio, which must not be published.**", minCPUSeconds)
		}
	}
	return ""
}

func backendName(x Backend) string {
	if x.Version != "" {
		return fmt.Sprintf("%s (%s)", x.Backend, x.Version)
	}
	return x.Backend
}

// ms renders milliseconds with one decimal below 100 and none above.
func ms(v float64) string {
	if v >= 100 {
		return fmt.Sprintf("%.0f ms", v)
	}
	return fmt.Sprintf("%.1f ms", v)
}

func single(m Measure) string {
	if m.N == 0 {
		return "n/a"
	}
	return ms(m.P50)
}

func triple(m Measure) string {
	if m.N == 0 {
		return "n/a"
	}
	return fmt.Sprintf("%s / %s / %s", ms(m.P50), ms(m.P90), ms(m.P99))
}

func spread(m Measure) string {
	if m.N == 0 {
		return "n/a"
	}
	return fmt.Sprintf("%s / %s / %s", ms(m.Min), ms(m.P50), ms(m.Max))
}

// baselineSpread renders the baseline side of an overhead. A baseline that
// failed shows its error, shortened, in place of figures.
func baselineSpread(o Overhead) string {
	if o.BaselineError != "" {
		return "failed: " + clip(oneLine(o.BaselineError), 80)
	}
	return spread(o.Baseline)
}

func ratio(o Overhead) string {
	v, ok := o.Ratio()
	if !ok {
		return "n/a"
	}
	return fmt.Sprintf("x%.2f", v)
}

func concurrency(c Concurrency) string {
	if c.Requested == 0 {
		return "n/a"
	}
	s := fmt.Sprintf("%d of %d ok, %s above the sleep", c.OK, c.Requested, ms(c.AboveSleepMS))
	if c.Error != "" {
		s += " (first error: " + clip(oneLine(c.Error), 80) + ")"
	}
	return s
}

func shortCommit(c string) string {
	dirty := strings.HasSuffix(c, "+dirty")
	c = strings.TrimSuffix(c, "+dirty")
	if len(c) > 12 {
		c = c[:12]
	}
	if dirty {
		c += "+dirty"
	}
	return c
}

// oneLine makes an error message fit in a sentence and in a table cell.
func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	s = strings.ReplaceAll(s, "|", "/")
	return strings.TrimRight(s, ".")
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func thousands(n int) string {
	s := fmt.Sprintf("%d", n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
