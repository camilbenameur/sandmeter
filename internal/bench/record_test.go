package bench

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite the golden files")

func ms2(values ...float64) []time.Duration {
	out := make([]time.Duration, len(values))
	for i, v := range values {
		out[i] = time.Duration(v * float64(time.Millisecond))
	}
	return out
}

func TestSummarise(t *testing.T) {
	empty := summarise(nil)
	if empty.N != 0 || empty.Samples == nil || len(empty.Samples) != 0 {
		t.Fatalf("no samples: %+v", empty)
	}
	one := summarise(ms2(7))
	if one.N != 1 || one.Min != 7 || one.P50 != 7 || one.P99 != 7 || one.Max != 7 || one.Mean != 7 {
		t.Fatalf("one sample: %+v", one)
	}
	// Nearest rank on 1..100, given out of order: the pth percentile is p.
	var hundred []float64
	for i := 100; i >= 1; i-- {
		hundred = append(hundred, float64(i))
	}
	m := summarise(ms2(hundred...))
	if m.N != 100 || m.Min != 1 || m.P50 != 50 || m.P90 != 90 || m.P99 != 99 || m.Max != 100 || m.Mean != 50.5 {
		t.Fatalf("1..100: %+v", m)
	}
	// The samples are kept as taken, not sorted.
	if m.Samples[0] != 100 || m.Samples[99] != 1 {
		t.Fatalf("samples were reordered: %v ... %v", m.Samples[0], m.Samples[99])
	}
	// Every percentile is a sample: no interpolation between 1 and 10.
	two := summarise(ms2(10, 1))
	if two.P50 != 1 || two.P90 != 10 || two.Mean != 5.5 {
		t.Fatalf("two samples: %+v", two)
	}
	// Ten samples: the median is the fifth, the minimum and maximum the ends.
	ten := summarise(ms2(5, 3, 9, 1, 7, 2, 8, 4, 10, 6))
	if ten.Min != 1 || ten.P50 != 5 || ten.Max != 10 {
		t.Fatalf("ten samples: %+v", ten)
	}
}

func TestRatio(t *testing.T) {
	o := Overhead{Sandbox: summarise(ms2(6300, 6100, 6200)), Baseline: summarise(ms2(6000, 6000, 6100))}
	if v, ok := o.Ratio(); !ok || v != 6200.0/6000.0 {
		t.Fatalf("%v %v", v, ok)
	}
	if got := ratio(o); got != "x1.03" {
		t.Fatalf("%q", got)
	}
	for name, o := range map[string]Overhead{
		"no baseline samples": {Sandbox: summarise(ms2(1))},
		"no sandbox samples":  {Baseline: summarise(ms2(1))},
		"a failed baseline":   {Sandbox: summarise(ms2(2)), Baseline: summarise(ms2(1)), BaselineError: "x"},
		"a zero baseline":     {Sandbox: summarise(ms2(2)), Baseline: summarise(ms2(0))},
	} {
		if _, ok := o.Ratio(); ok || ratio(o) != "n/a" {
			t.Errorf("%s gives a ratio", name)
		}
	}
}

// goldenRecord is a record with every part filled, as a run on two backends
// writes it.
func goldenRecord() Record {
	backend := func(name, version string, scale float64) Backend {
		s := func(values ...float64) Measure {
			for i := range values {
				values[i] *= scale
			}
			return summarise(ms2(values...))
		}
		return Backend{
			Backend: name, Version: version, ImageDigest: "sha256:c64c687cbea9300178b30c95835354e34fb6ec9a7b8dac73a7a0b7d1ed6e9ea9",
			ExecWarm: s(12, 11, 14, 13), ColdSession: s(40, 38, 45, 41), CommandOnly: s(6, 5, 7, 6),
			Snapshot: s(0.3, 0.4), RestoreEmpty: s(0.3, 0.2), RestoreFiles: s(9, 11), RestoreFileCount: 1000,
			CPU:           Overhead{Work: 4_800_000, Sandbox: summarise(ms2(6100*scale, 6200*scale, 6150*scale)), Baseline: summarise(ms2(6000, 6050, 6020))},
			IO:            Overhead{Work: 128 << 20, Sandbox: summarise(ms2(410*scale, 400*scale, 430*scale)), Baseline: summarise(ms2(390, 380, 400))},
			BaselineChild: &BaselineProof{HostUID: 100000, HostGID: 100000, UIDMap: "0 100000 65536"},
			Concurrency:   Concurrency{Requested: 20, OK: 20, WallMS: 2000 + 140*scale, SleepMS: 2000, AboveSleepMS: 140 * scale},
		}
	}
	return Record{
		Schema: Schema,
		Date:   time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC),
		Image:  "docker.io/library/alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf",
		Environment: Environment{
			CPUModel: "AMD EPYC 7763 64-Core Processor", VCPUs: 4, MemoryMB: 15990, Kernel: "6.8.0-1017-azure", Arch: "amd64",
			GoVersion: "go1.27.4", LabVersion: "v0.1.0", LabCommit: "0123456789abcdef0123456789abcdef01234567", StateFilesystem: "ext4",
		},
		Settings: Settings{StartRuns: 4, SnapshotRuns: 2, Concurrency: 20, OverheadRuns: 3, CPUSeconds: 6, IOBytes: 128 << 20, SleepSeconds: 2},
		Backends: []Backend{backend("native", "", 1), backend("gvisor", "runsc version release-20261116.0", 5)},
	}
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run the test with -update to write it)", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs from what is rendered now (run the test with -update after checking the change):\n%s", path, got)
	}
}

func TestRecordGolden(t *testing.T) {
	rec := goldenRecord()
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "record.golden.json", append(data, '\n'))
	golden(t, "record.golden.md", []byte(rec.Markdown()))

	// The record reads back as it was written.
	var back Record
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	again, _ := json.MarshalIndent(back, "", "  ")
	if !bytes.Equal(data, again) {
		t.Error("the record changes in a round trip")
	}
	// A stable schema: tagged keys, the schema string, raw samples.
	for _, want := range []string{`"schema": "sandmeter.bench/v1"`, `"samples_ms": [`, `"exec_warm_session"`, `"cold_session"`,
		`"command_only_backend_reported"`, `"image_digest"`, `"state_filesystem": "ext4"`, `"cpu_model"`, `"go_version"`, `"lab_commit"`, `"host_uid": 100000`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("the record lacks %s", want)
		}
	}
	// No key is an untagged Go field name.
	var generic map[string]any
	if err := json.Unmarshal(data, &generic); err != nil {
		t.Fatal(err)
	}
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, child := range x {
				if k != strings.ToLower(k) {
					t.Errorf("key %s%s is not in the record's lower-case form", path, k)
				}
				walk(path+k+".", child)
			}
		case []any:
			for _, child := range x {
				walk(path, child)
			}
		}
	}
	walk("", generic)
}

func TestRecordDoesNotNameTheMachine(t *testing.T) {
	host, err := os.Hostname()
	if err != nil || host == "" {
		t.Skip("no host name to look for")
	}
	rec, err := Run(t.Context(), newFake(), options(&fakeBaseline{takes: time.Millisecond}, "native"))
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]any
	_ = json.Unmarshal(data, &generic)
	for _, key := range []string{"host", "hostname", "Host"} {
		if _, ok := generic[key]; ok {
			t.Errorf("the record has a %q key", key)
		}
	}
	if env, _ := generic["environment"].(map[string]any); env != nil {
		for k, v := range env {
			if s, ok := v.(string); ok && s == host {
				t.Errorf("environment.%s is the host name", k)
			}
		}
	}
	if len(host) > 3 && (bytes.Contains(data, []byte(`"`+host+`"`)) || strings.Contains(rec.Markdown(), " "+host+" ")) {
		t.Errorf("the host name %q is in the record", host)
	}
	e := rec.Environment
	if e.CPUModel == "" || e.VCPUs < 1 || e.Kernel == "" || e.Arch == "" || !strings.HasPrefix(e.GoVersion, "go") ||
		e.LabVersion != "v0.0.0-test" || e.LabCommit == "" || e.StateFilesystem == "" {
		t.Errorf("environment %+v", e)
	}
}

func TestShortCPULoopIsMarked(t *testing.T) {
	rec := goldenRecord()
	if strings.Contains(rec.Markdown(), "must not be published") {
		t.Fatal("a 6 s loop is marked as too short")
	}
	rec.Backends[0].CPU.Sandbox = summarise(ms2(900, 1000, 1100))
	if !strings.Contains(rec.Markdown(), "less than 5 s here") || !strings.Contains(rec.Markdown(), "must not be published") {
		t.Fatalf("a 1 s loop is not marked:\n%s", rec.Markdown())
	}
}

func TestEnvironmentReaders(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	x86 := write("x86", "processor\t: 0\nvendor_id\t: AuthenticAMD\nmodel name\t: AMD EPYC 7763 64-Core Processor\n\nprocessor\t: 1\nmodel name\t: other\n")
	if got := cpuModel(x86); got != "AMD EPYC 7763 64-Core Processor" {
		t.Errorf("x86: %q", got)
	}
	arm := write("arm", "processor\t: 0\nBogoMIPS\t: 50.00\nCPU implementer\t: 0x41\nCPU part\t: 0xd0c\n")
	if got := cpuModel(arm); got != "implementer 0x41 part 0xd0c" {
		t.Errorf("arm64: %q", got)
	}
	if got := cpuModel(filepath.Join(dir, "missing")); got != "unknown" {
		t.Errorf("missing: %q", got)
	}
	mem := write("meminfo", "MemTotal:       16374252 kB\nMemFree:         1 kB\n")
	if got := memTotalMB(mem); got != 15990 {
		t.Errorf("memory: %d", got)
	}
	if got := filesystemType(filepath.Join(dir, "not", "there", "yet")); got == "" || got == "unknown" {
		t.Errorf("filesystem of a directory to be created: %q", got)
	}
	if got := filesystemType(""); got != "unknown" {
		t.Errorf("no directory: %q", got)
	}
	if kernelRelease() == "" {
		t.Error("no kernel release")
	}
}

func TestRenderHelpers(t *testing.T) {
	if ms(5.74) != "5.7 ms" || ms(456.4) != "456 ms" || thousands(1000) != "1,000" || thousands(100000) != "100,000" || thousands(12) != "12" {
		t.Error("number formats")
	}
	if shortCommit("0123456789abcdef0123+dirty") != "0123456789ab+dirty" || shortCommit("unknown") != "unknown" {
		t.Error("commit formats")
	}
	if oneLine("a | b\n  c.") != "a / b c" {
		t.Errorf("%q", oneLine("a | b\n  c."))
	}
}
