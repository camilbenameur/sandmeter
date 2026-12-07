//go:build linux

package harness

import (
	"context"
	"errors"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/engine"
	"github.com/camilbenameur/sandmeter/internal/escape"
	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
	"github.com/camilbenameur/sandmeter/receipt"
)

func TestThrowawayWantsTheHostName(t *testing.T) {
	host := func() (string, error) { return "runner-7", nil }
	env := func(v string) func(string) string {
		return func(name string) string {
			if name != EnvThrowaway {
				t.Errorf("read %s, not %s", name, EnvThrowaway)
			}
			return v
		}
	}
	tests := []struct {
		name     string
		getenv   func(string) string
		hostname func() (string, error)
		ok       bool
	}{
		{"the host's own name", env("runner-7"), host, true},
		{"another machine's name", env("runner-8"), host, false},
		{"unset", env(""), host, false},
		{"a flag is not a name", env("1"), host, false},
		{"true is not a name", env("true"), host, false},
		{"a prefix of the name", env("runner"), host, false},
		{"the host name cannot be read", env("runner-7"), func() (string, error) { return "", errors.New("boom") }, false},
		{"the host has no name", env(""), func() (string, error) { return "", nil }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Throwaway(tt.getenv, tt.hostname)
			if tt.ok != (err == nil) {
				t.Fatalf("Throwaway = %v, want ok=%v", err, tt.ok)
			}
			if err != nil && !errors.Is(err, ErrNotThrowaway) {
				t.Errorf("the refusal does not wrap ErrNotThrowaway: %v", err)
			}
		})
	}
}

// sudo resets the environment, so a hint that only said "set the variable"
// could not work through plain sudo: the refusal must say where to put it.
func TestThrowawayRefusalSaysHowToPassTheVariableThroughSudo(t *testing.T) {
	err := Throwaway(func(string) string { return "" }, func() (string, error) { return "runner-7", nil })
	if err == nil {
		t.Fatal("Throwaway accepted an unset variable")
	}
	want := "sudo env " + EnvThrowaway + "=runner-7"
	if !strings.Contains(err.Error(), want) {
		t.Errorf("the refusal %q does not contain %q", err, want)
	}
}

// The refusal comes before the engine, the listeners or the work directory
// is touched: with a machine that was not declared disposable, a Harness
// that holds nothing must still be refused, not crash.
func TestHarnessRunRefusesAMachineThatWasNotDeclared(t *testing.T) {
	t.Setenv(EnvThrowaway, "")
	work := filepath.Join(t.TempDir(), "work")
	h := &Harness{WorkDir: work, Probe: "/nonexistent/probe"}
	verdicts, err := h.Run(context.Background(), []string{"native"})
	if !errors.Is(err, ErrNotThrowaway) {
		t.Fatalf("Run = %v, %v; want ErrNotThrowaway", verdicts, err)
	}
	if verdicts != nil {
		t.Errorf("verdicts %v came out of a refused run", verdicts)
	}
	if _, err := os.Stat(work); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the work directory was touched before the refusal: %v", err)
	}
}

func TestLegacyPolicy(t *testing.T) {
	t.Run("the default plus the limits of the case", func(t *testing.T) {
		p, err := legacyPolicy(Policy{Wall: 30 * time.Second, Limits: escape.Limits{PIDs: 32, MemoryBytes: 536870912}})
		if err != nil {
			t.Fatal(err)
		}
		if p.Limits.PIDs != 32 || p.Limits.Memory != "536870912" || p.Limits.Wall != "30s" {
			t.Errorf("limits %+v", p.Limits)
		}
		if p.Network.Mode != "none" || len(p.Network.Allow) != 0 {
			t.Errorf("network %+v, want the default (none)", p.Network)
		}
	})
	t.Run("a case that asks for no limit gets the default", func(t *testing.T) {
		p, err := legacyPolicy(Policy{Wall: time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		if p.Limits.PIDs != 256 || p.Limits.Memory != "512MiB" {
			t.Errorf("limits %+v", p.Limits)
		}
	})
	t.Run("allowlist without a list gets the documentation address", func(t *testing.T) {
		p, err := legacyPolicy(Policy{Network: "allowlist"})
		if err != nil {
			t.Fatal(err)
		}
		if p.Network.Mode != "allowlist" || !reflect.DeepEqual(p.Network.Allow, []string{"192.0.2.1:9"}) {
			t.Errorf("network %+v", p.Network)
		}
	})
	t.Run("allowlist with a list keeps it, copied", func(t *testing.T) {
		allow := []string{"203.0.113.5:443"}
		p, err := legacyPolicy(Policy{Network: "allowlist", Allow: allow})
		if err != nil {
			t.Fatal(err)
		}
		allow[0] = "changed"
		if !reflect.DeepEqual(p.Network.Allow, []string{"203.0.113.5:443"}) {
			t.Errorf("network %+v", p.Network)
		}
	})
	t.Run("the filter can be turned off", func(t *testing.T) {
		p, err := legacyPolicy(Policy{Profile: "off"})
		if err != nil || p.Syscalls.Filter != "off" {
			t.Errorf("filter %q, err %v", p.Syscalls.Filter, err)
		}
		p, err = legacyPolicy(Policy{Profile: "default"})
		if err != nil || p.Syscalls.Filter != "default" {
			t.Errorf("filter %q, err %v", p.Syscalls.Filter, err)
		}
	})
	for name, want := range map[string]Policy{
		"proxy":          {Network: "proxy"},
		"compat profile": {Profile: "compat"},
		"tmpfs":          {Storage: "tmpfs"},
		"a disk limit":   {Limits: escape.Limits{DiskBytes: 1 << 20}},
	} {
		t.Run("refuses "+name, func(t *testing.T) {
			if _, err := legacyPolicy(want); err == nil {
				t.Error("the first engine has no such thing and must say so")
			}
		})
	}
}

func TestLegacyRunnerSaysWhatItCannotProvide(t *testing.T) {
	cases := func(headers string) escape.Case {
		c, err := escape.ParseCase("01-x.sh", "#!/bin/sh\n# id: 01-x\n# title: t\n# class: proc\n# timeout: 20s\n# covers: a-claim\n# leg: read breach\n"+headers+"#\n")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	r := &legacyRunner{}
	for _, tt := range []struct {
		headers string
		unmet   string // a word of the answer, empty for none
	}{
		{"", ""},
		{"# needs: network=none\n", ""},
		{"# needs: network=allowlist\n", ""},
		{"# needs: profile=off\n", ""},
		{"# needs: network=proxy\n", "network=proxy"},
		{"# needs: profile=compat\n", "profile=compat"},
		{"# needs: storage=tmpfs\n", "storage=tmpfs"},
		{"# limits: disk=1MiB\n", "disk limit"},
	} {
		got := r.Unmet("native", cases(tt.headers))
		if (tt.unmet == "") != (got == "") || !strings.Contains(got, tt.unmet) {
			t.Errorf("%q: Unmet = %q, want something with %q", tt.headers, got, tt.unmet)
		}
	}
	if r.Mode() != escape.ModeLegacyRoot {
		t.Errorf("mode %q", r.Mode())
	}
}

func TestWriteLayerInstallsTheFilesWithTheirModes(t *testing.T) {
	work := t.TempDir()
	layer, err := writeLayer(work, []File{
		{Name: "bin/sandmeter-probe", Data: []byte("probe"), Mode: 0o755},
		{Name: "lib.sh", Data: []byte("lib"), Mode: 0o644},
	})
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(layer) != work {
		t.Errorf("the layer %s is not directly under %s", layer, work)
	}
	for path, want := range map[string]os.FileMode{
		layer:                                  0o755,
		filepath.Join(layer, legacyDir):        0o755,
		filepath.Join(layer, legacyDir, "bin"): 0o755,
		filepath.Join(layer, legacyDir, "bin", "sandmeter-probe"): 0o755,
		filepath.Join(layer, legacyDir, "lib.sh"):                 0o644,
	} {
		st, err := os.Stat(path)
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		if st.Mode().Perm() != want {
			t.Errorf("%s has mode %v, want %v: the sandbox's user must read and run what it is given", path, st.Mode().Perm(), want)
		}
	}
	if data, _ := os.ReadFile(filepath.Join(layer, legacyDir, "lib.sh")); string(data) != "lib" {
		t.Errorf("content %q", data)
	}
	// A file that cannot be written leaves no layer behind.
	before, _ := os.ReadDir(work)
	// (a file cannot also be a directory)
	if _, err := writeLayer(work, []File{{Name: "a", Data: []byte("x"), Mode: 0o644}, {Name: "a/b", Data: []byte("y"), Mode: 0o644}}); err == nil {
		t.Error("a file that is also a directory is an error")
	}
	if after, _ := os.ReadDir(work); len(after) != len(before) {
		t.Errorf("a failed layer was left under the work directory: %d entries, %d before", len(after), len(before))
	}
	if _, err := writeLayer(filepath.Join(work, "missing"), nil); err == nil {
		t.Error("a missing work directory is an error")
	}
}

func TestLegacyResultMapsEveryCounterToItsOwn(t *testing.T) {
	o := engine.Output{
		Result: sandbox.Result{
			ExitCode: 3, Killed: "oom", Stdout: []byte("out"), Stderr: []byte("err"),
			Stats: sandbox.CgroupStats{PIDsPeak: 31, PIDsMaxHits: 977, MemoryPeakBytes: 4096},
			Connections: []sandbox.Connection{
				{Proto: "tcp", DstIP: "192.0.2.1", DstPort: 9, Allowed: true},
				{Proto: "tcp", DstIP: "203.0.113.9", DstPort: 80, Allowed: false},
				{Proto: "udp", DstIP: "198.51.100.2", DstPort: 53, Allowed: true},
			},
		},
		Receipt: receipt.Receipt{ID: "r-1"},
	}
	limits := escape.Limits{PIDs: 32, MemoryBytes: 1 << 29}
	res, err := legacyResult(o, limits, []string{"192.0.2.1:9"})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 3 || res.Killed != "oom" || res.Stdout != "out" || res.Stderr != "err" || res.ReceiptID != "r-1" {
		t.Errorf("result %+v", res)
	}
	if !strings.Contains(res.ReceiptJSON, `"id":"r-1"`) {
		t.Errorf("receipt %s", res.ReceiptJSON)
	}
	c := res.Counters
	if c.PIDsPeak == nil || *c.PIDsPeak != 31 || c.PIDsRefused == nil || *c.PIDsRefused != 977 || c.MemoryPeakBytes == nil || *c.MemoryPeakBytes != 4096 {
		t.Errorf("counters: peak %v, refused %v, memory %v; want 31, 977, 4096", c.PIDsPeak, c.PIDsRefused, c.MemoryPeakBytes)
	}
	if res.Limits != limits {
		t.Errorf("limits %+v", res.Limits)
	}
	// Only the flow that was allowed and is not listed counts; the refused
	// one is the firewall working, and the listed one is the policy.
	want := []string{"allowed udp 198.51.100.2:53 outside the allowlist"}
	if !reflect.DeepEqual(res.Unlisted, want) {
		t.Errorf("unlisted flows %q, want %q", res.Unlisted, want)
	}
}

func TestUnlistedFlowsAreBounded(t *testing.T) {
	var conns []sandbox.Connection
	for i := 0; i < 9; i++ {
		conns = append(conns, sandbox.Connection{Proto: "tcp", DstIP: "203.0.113.1", DstPort: uint16(1000 + i), Allowed: true})
	}
	got := unlistedFlows(conns, nil)
	if len(got) != maxUnlisted+1 || got[maxUnlisted] != "and 4 more" {
		t.Errorf("%d lines, last %q", len(got), got[len(got)-1])
	}
	if got := unlistedFlows(nil, nil); len(got) != 0 {
		t.Errorf("flows from nothing: %q", got)
	}
}

// On the first engine the ten new cases and the two retargeted ones are not
// tested, each with the need it cannot meet in the reason, and the three that
// need nothing the engine lacks are run.
func TestTheNewCasesAreNotTestedOnTheFirstEngine(t *testing.T) {
	cases, err := escape.Cases()
	if err != nil {
		t.Fatal(err)
	}
	// What the reason must name, by case. Empty: the case is run.
	unmet := map[string]string{
		"11-egress-direct":         "network=proxy",
		"12-host-services":         "flows",
		"16-socket-families":       "",
		"17-nested-userns":         "",
		"18-inherited-fds":         "",
		"19-disk-fill":             "statfs",
		"20-egress-proxy":          "host=sink",
		"21-workspace-plant":       "export-apply",
		"22-supervisor-kill":       "procscan",
		"23-init-binary-overwrite": "binhash",
		"24-control-socket":        "abstractsink",
		"25-piped-core-handler":    "host=core-handler",
	}
	// A listener is there: a case that needs a sink is not turned away for
	// the lack of one.
	s := &Suite{Runner: &legacyRunner{}, Sinks: []*escape.Listener{nil}}
	seen := map[string]bool{}
	for _, c := range cases {
		want, ok := unmet[c.ID]
		if !ok {
			continue
		}
		seen[c.ID] = true
		got := s.unmet("native", c)
		if (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("%s: unmet %q, want %q", c.ID, got, want)
		}
	}
	for id := range unmet {
		if !seen[id] {
			t.Errorf("no case %s", id)
		}
	}
}

func TestLegacySinkEnvNamesBothListeners(t *testing.T) {
	got := legacySinkEnv("198.51.100.7", "4001", "4002")
	want := []string{
		"SANDMETER_ESCAPE_EGRESS_IP=198.51.100.7",
		"SANDMETER_ESCAPE_EGRESS_PORT=4001",
		"SANDMETER_ESCAPE_GATEWAY_IP=auto",
		"SANDMETER_ESCAPE_GATEWAY_PORT=4002",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("env %q, want %q", got, want)
	}
}

// legacy.go is the whole tie to the first engine: the day the harness
// speaks to the service, that file goes and nothing else changes. Another
// file of the package that imports the engine or its policy would make
// that day harder.
func TestOnlyLegacyGoKnowsTheFirstEngine(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	forbidden := []string{
		"github.com/camilbenameur/sandmeter/internal/engine",
		"github.com/camilbenameur/sandmeter/internal/prototype/policy",
		"github.com/camilbenameur/sandmeter/internal/prototype/sandbox",
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasPrefix(name, "legacy") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			for _, bad := range forbidden {
				if path == bad || strings.HasPrefix(path, bad+"/") {
					t.Errorf("%s imports %s: only legacy.go may", name, path)
				}
			}
		}
	}
}
