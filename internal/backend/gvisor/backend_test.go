//go:build linux

package gvisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/hostprobe"
	"github.com/camilbenameur/sandmeter/internal/layers"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/internal/sandbox/sandboxtest"
	"github.com/camilbenameur/sandmeter/policy"
)

func TestStartRefusesWhatTheBackendDoesNotOffer(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*sandbox.Spec)
		want   error
		text   string
	}{
		"the proxy": {func(s *sandbox.Spec) { s.Network.Mode = sandbox.NetworkProxy }, sandbox.ErrUnsupported, "not offered"},
		"a task limit": {func(s *sandbox.Spec) { s.Limits.PIDs = sandbox.AtMost(100) }, sandbox.ErrUnsupported,
			"counts the runtime's threads"},
		"too little memory": {func(s *sandbox.Spec) { s.Limits.MemoryBytes = sandbox.AtMost(MinMemoryBytes - 1) }, sandbox.ErrUnsupported, "boot"},
		"a malformed Spec":  {func(s *sandbox.Spec) { s.Workdir = "" }, sandbox.ErrInvalid, "working directory"},
		"another id base":   {func(s *sandbox.Spec) { s.IDBase += 65536 }, sandbox.ErrInvalid, "id base"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, scriptBodies{})
			spec := r.spec()
			r.build(Config{IDBase: spec.IDBase})
			tc.change(&spec)
			_, err := r.b.Start(context.Background(), spec)
			if !errors.Is(err, tc.want) || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("Start: %v, want %v mentioning %q", err, tc.want, tc.text)
			}
			if r.group.removed != 0 || r.tree.mounts != 0 {
				t.Error("a refused Spec touched the host")
			}
		})
	}
}

func TestStartNeedsAPrivateMountNamespace(t *testing.T) {
	r := newRig(t, scriptBodies{})
	r.sys.inPrivateMountNS = func() bool { return false }
	r.build(Config{})
	_, err := r.b.Start(context.Background(), r.spec())
	if err == nil || !strings.Contains(err.Error(), "EnterPrivateMountNS") {
		t.Fatalf("Start: %v, want the remedy", err)
	}
}

func TestStartLooksAtRunscAgainAndFailsWithTheReason(t *testing.T) {
	r := newRig(t, scriptBodies{})
	r.build(Config{})
	if err := os.WriteFile(r.runsc, []byte("#!/bin/sh\necho 'runsc version release-20260101.0'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := r.b.Start(context.Background(), r.spec())
	if err == nil || !strings.Contains(err.Error(), "older than release-20261012.0") {
		t.Fatalf("Start: %v, want the release that is too old", err)
	}
}

func TestStartLeavesNothingBehindWhenItFails(t *testing.T) {
	r := newRig(t, scriptBodies{})
	r.sys.createTree = func(string, layers.Config) (layerTree, error) { return nil, errors.New("no overlay here") }
	r.build(Config{})
	_, err := r.b.Start(context.Background(), r.spec())
	if err == nil || !strings.Contains(err.Error(), "no overlay here") {
		t.Fatalf("Start: %v", err)
	}
	if r.group.removed != 1 {
		t.Errorf("the session's group was removed %d times, want once", r.group.removed)
	}

	r2 := newRig(t, scriptBodies{})
	r2.sys.openFloor = func(string, int64, int64) (floorGuard, error) { return nil, errors.New("not a state directory") }
	r2.build(Config{})
	if _, err := r2.b.Start(context.Background(), r2.spec()); err == nil || r2.tree.closes != 1 || r2.group.removed != 1 {
		t.Errorf("Start: %v, trees closed %d, groups removed %d", err, r2.tree.closes, r2.group.removed)
	}
}

func TestStateDirectoryHoldsTheSessionDirectory(t *testing.T) {
	r := newRig(t, scriptBodies{})
	r.build(Config{StateDir: t.TempDir()})
	_, err := r.b.Start(context.Background(), r.spec())
	if !errors.Is(err, sandbox.ErrInvalid) {
		t.Fatalf("Start: %v, want a session directory outside the state directory refused", err)
	}
}

func TestMinimumFloorOfTheConfigWins(t *testing.T) {
	r := newRig(t, scriptBodies{})
	var gotBytes, gotInodes int64
	r.sys.openFloor = func(_ string, b, i int64) (floorGuard, error) { gotBytes, gotInodes = b, i; return r.floor, nil }
	r.build(Config{MinFreeBytes: 5 << 30, MinFreeInodes: 5})
	spec := r.spec()
	r.start(spec)
	if gotBytes != 5<<30 || gotInodes != spec.Floor.MinFreeInodes {
		t.Errorf("floor %d bytes %d inodes, want the larger of each", gotBytes, gotInodes)
	}
}

// configOf runs one command and returns the configuration it was given.
func configOf(t *testing.T, r *rig, spec sandbox.Spec) (*session, bundleConfig) {
	t.Helper()
	rec := t.TempDir()
	r.runsc = fakeRunsc(t, versionLine("release-20261019.0"), scriptBodies{run: fmt.Sprintf(`cp "$(dirname "$log")/config.json" %s/config.json`, rec)})
	r.sys.fs = trustedFS{regular: map[string]bool{r.runsc: true}}
	r.b = nil
	s := r.start(spec)
	if res := execOK(t, s, "true"); res.Status != sandbox.StatusExited {
		t.Fatalf("the command ended %s: %s", res.Status, res.Error)
	}
	raw, err := os.ReadFile(filepath.Join(rec, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg bundleConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	return s, cfg
}

func TestTheMappingIsUsedWhenTheWayIsSearchable(t *testing.T) {
	r := newRig(t, scriptBodies{})
	spec := r.spec()
	s, cfg := configOf(t, r, spec)
	m, ok := MappingOf(s)
	if !ok || !m.Used || m.Reason != "" {
		t.Fatalf("mapping %+v", m)
	}
	want := []ociIDMapping{{ContainerID: 0, HostID: spec.IDBase, Size: sandbox.IDCount}}
	if len(cfg.Linux.UIDMappings) != 1 || cfg.Linux.UIDMappings[0] != want[0] || len(cfg.Linux.GIDMappings) != 1 || cfg.Linux.GIDMappings[0] != want[0] {
		t.Errorf("mappings %+v %+v, want %+v", cfg.Linux.UIDMappings, cfg.Linux.GIDMappings, want)
	}
	if !hasNamespace(cfg, "user") {
		t.Error("no user namespace")
	}
	if got := strings.Join(r.chowns, ","); !strings.Contains(got, fmt.Sprintf("gv 0:%d", spec.IDBase)) || !strings.Contains(got, fmt.Sprintf("b1 0:%d", spec.IDBase)) {
		t.Errorf("chowns %q: the session's directories belong to the group of the id base", got)
	}
	info, err := os.Stat(s.work)
	if err != nil || info.Mode().Perm() != 0o710 {
		t.Errorf("the work directory: %v, %v", info, err)
	}
}

func TestADirectoryThatCannotBeSearchedDowngradesAndSaysWhich(t *testing.T) {
	r := newRig(t, scriptBodies{})
	r.blk = &blocker{Path: "/home/state", Mode: os.ModeDir | 0o700, UID: 0, GID: 0}
	s, cfg := configOf(t, r, r.spec())
	m, _ := MappingOf(s)
	if m.Used || !strings.Contains(m.Reason, `"/home/state"`) || !strings.Contains(m.Reason, "0700") {
		t.Fatalf("mapping %+v: want the downgrade with the directory and its mode", m)
	}
	if hasNamespace(cfg, "user") || len(cfg.Linux.UIDMappings) != 0 {
		t.Errorf("a downgraded session has a user namespace: %+v", cfg.Linux)
	}
	if len(r.chowns) != 0 {
		t.Errorf("chowns %v: nothing is given to the id base without the mapping", r.chowns)
	}
	info, err := os.Stat(s.work)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("the work directory: %v, %v", info, err)
	}
}

func TestAProjectIsCarriedOnlyUnderTheMapping(t *testing.T) {
	r := newRig(t, scriptBodies{})
	r.blk = &blocker{Path: "/home/state", Mode: os.ModeDir | 0o700}
	r.build(Config{})
	spec := r.spec()
	spec.Workspace = t.TempDir()
	_, err := r.b.Start(context.Background(), spec)
	if !errors.Is(err, sandbox.ErrUnsupported) || !strings.Contains(err.Error(), "no project") || !strings.Contains(err.Error(), "/home/state") {
		t.Fatalf("Start: %v, want the project refused with the directory named", err)
	}
	if r.group.removed != 0 || r.tree.mounts != 0 {
		t.Error("a refused project touched the host")
	}

	// The engine reads the remedy where the refusal is: the session directory
	// is made for the group of the id base when it is created.
	if !strings.Contains(err.Error(), "searchable by the group of the id base") {
		t.Errorf("Start: %v, want the remedy named", err)
	}

	r.blk = nil
	if _, err := r.b.Start(context.Background(), spec); err != nil {
		t.Errorf("under the mapping: %v", err)
	}
}

func hasNamespace(cfg bundleConfig, kind string) bool {
	for _, n := range cfg.Linux.Namespaces {
		if n.Type == kind {
			return true
		}
	}
	return false
}

func TestInfo(t *testing.T) {
	r := newRig(t, scriptBodies{})
	info := r.build(Config{}).Info()
	if info.Name != policy.BackendGVisor || info.Scope != sandbox.ScopeRuntimeAndWorkload || info.Version != "release-20261019.0" {
		t.Errorf("info %+v", info)
	}
	rt, ok := RuntimeOf(r.b)
	if !ok || rt.Path != r.runsc || !rt.Usable() {
		t.Errorf("runtime %+v", rt)
	}
	if _, ok := RuntimeOf(sandboxtest.New()); ok {
		t.Error("RuntimeOf answered for another backend")
	}
}

func TestCapabilities(t *testing.T) {
	report := sandboxtest.PassingReport()
	t.Run("what is withdrawn and what is not", func(t *testing.T) {
		r := newRig(t, scriptBodies{})
		c := r.build(Config{}).Capabilities(report)
		if c.Backend != policy.BackendGVisor || !c.Usable() || c.MinMemoryBytes != MinMemoryBytes || c.MinPIDs != 0 {
			t.Fatalf("capabilities %+v", c)
		}
		if got := c.Control(policy.ControlPIDs); got.Enforced || !strings.Contains(got.Reason, "threads") {
			t.Errorf("pids: %+v", got)
		}
		if got := c.Control(policy.ControlNetworkProxy); got.Enforced || !strings.Contains(got.Reason, "not offered on gVisor") {
			t.Errorf("proxy: %+v", got)
		}
		// The host report backs this control with the host's user namespaces
		// alone. Nothing in this backend refuses a user namespace created
		// inside the Sentry, so the claim is withdrawn with the reason.
		if !report.Capabilities(policy.BackendGVisor).Control(policy.ControlNoNestedUserns).Enforced {
			t.Fatal("the passing report no longer backs userns.nested for gvisor: the test below proves nothing")
		}
		if got := c.Control(policy.ControlNoNestedUserns); got.Enforced || !strings.Contains(got.Reason, "emulates user namespaces") || !strings.Contains(got.Reason, "off does not") {
			t.Errorf("userns.nested: %+v, want it withdrawn with the reason", got)
		}
		for _, id := range []policy.ControlID{policy.ControlMemory, policy.ControlCPU, policy.ControlWall, policy.ControlNetworkNone, policy.ControlDiskFloor, policy.ControlSyscallDefault} {
			if !c.Control(id).Enforced {
				t.Errorf("%s is not enforced: %+v", id, c.Control(id))
			}
		}
	})
	t.Run("a task limit is refused by the policy check", func(t *testing.T) {
		r := newRig(t, scriptBodies{})
		c := r.build(Config{}).Capabilities(report)
		pids := int64(100)
		n := policy.Normal{}
		n.Limits.PIDs = &pids
		var refused bool
		for _, req := range n.Requires() {
			if req.Control == policy.ControlPIDs && !c.Control(req.Control).Enforced {
				refused = true
			}
		}
		if !refused {
			t.Error("limits.pids is required and its control is not enforced, but the policy does not see it")
		}
	})
	t.Run("the host probe's own runsc problem is not listed twice", func(t *testing.T) {
		r := newRig(t, scriptBodies{})
		rep := sandboxtest.PassingReport()
		rep.Set(hostprobe.Check{ID: hostprobe.CheckRunsc, Outcome: hostprobe.No, Detail: "runsc is not installed at /x", Fix: "install it"})
		c := r.build(Config{Runsc: "/nonexistent/runsc"}).Capabilities(rep)
		var n int
		for _, p := range c.Problems {
			if p.ID == string(hostprobe.CheckRunsc) || p.ID == problemRuntimeID {
				n++
			}
		}
		if n != 1 {
			t.Errorf("problems %+v: want the runsc defect listed once", c.Problems)
		}
	})
	t.Run("without runsc", func(t *testing.T) {
		r := newRig(t, scriptBodies{})
		c := r.build(Config{Runsc: "/nonexistent/runsc"}).Capabilities(report)
		if c.Usable() {
			t.Fatal("a backend without runsc is usable")
		}
		last := c.Problems[len(c.Problems)-1]
		if last.ID != "gvisor.runtime" || last.Fix == "" || !strings.Contains(last.Detail, "/nonexistent/runsc") {
			t.Errorf("problem %+v: want the path and a remedy", last)
		}
	})
	t.Run("a project", func(t *testing.T) {
		state := t.TempDir()
		for name, tc := range map[string]struct {
			cfg  Config
			blk  *blocker
			err  error
			want string // "" means carried
		}{
			"the way is searchable": {Config{IDBase: 65536, StateDir: state}, nil, nil, ""},
			"a directory is closed": {Config{IDBase: 65536, StateDir: state}, &blocker{Path: "/home/x", Mode: os.ModeDir | 0o700}, nil, `"/home/x"`},
			"no id base":            {Config{StateDir: state}, nil, nil, "id base was not given"},
			"no state directory":    {Config{IDBase: 65536}, nil, nil, "state directory was not given"},
			"the walk failed":       {Config{IDBase: 65536, StateDir: state}, nil, errors.New("permission denied"), "permission denied"},
		} {
			r := newRig(t, scriptBodies{})
			r.sys.unsearchable = func(string, uint32, uint32) (*blocker, error) { return tc.blk, tc.err }
			got := r.build(tc.cfg).Capabilities(report).Control(policy.ControlWorkspace)
			if tc.want == "" && !got.Enforced {
				t.Errorf("%s: not carried: %+v", name, got)
			}
			if tc.want != "" && (got.Enforced || !strings.Contains(got.Reason, tc.want) || !strings.Contains(got.Reason, "no project")) {
				t.Errorf("%s: %+v, want a refusal mentioning %s", name, got, tc.want)
			}
		}
	})
}

func TestSnapshotsAndLayersGoThroughTheTree(t *testing.T) {
	r := newRig(t, scriptBodies{})
	s := r.start(r.spec())
	if _, err := s.Snapshot(context.Background()); err != nil || r.tree.snaps != 1 {
		t.Errorf("Snapshot: %v, %d", err, r.tree.snaps)
	}
	if _, err := s.Layers(); err != nil {
		t.Errorf("Layers: %v", err)
	}
	if err := s.Restore(context.Background(), sandbox.ImageBase); err != nil {
		t.Errorf("Restore: %v", err)
	}
}

// A policy that sets a task limit is refused by the policy check, with the
// backend's reason, before anything runs; a policy that leaves it out runs
// without the limit, and the record says so.
func TestAPolicyWithATaskLimitIsRefusedByTheCheck(t *testing.T) {
	r := newRig(t, scriptBodies{})
	caps := r.build(Config{}).Capabilities(sandboxtest.PassingReport())

	p := policy.Default()
	p.Limits.PIDs = policy.Num(100)
	_, _, violations := policy.Resolve(p, policy.BuiltinCeiling(), caps)
	var found bool
	for _, v := range violations {
		if v.Key == policy.KeyLimitPIDs && strings.Contains(v.Reason, "counts the runtime's threads") {
			found = true
		}
	}
	if !found {
		t.Fatalf("violations %v: want limits.pids refused with the backend's reason", violations)
	}

	// The refusal of nested user namespaces is always required and this
	// backend does not offer it: whatever the policy, it is refused for that
	// and for nothing else.
	_, _, violations = policy.Resolve(policy.Policy{Version: policy.Version2}, policy.BuiltinCeiling(), caps)
	if len(violations) != 1 || !strings.Contains(violations[0].Reason, "user namespaces") {
		t.Fatalf("violations %v: want the one refusal of nested user namespaces", violations)
	}

	// With that control granted (a decision that is not this package's), a
	// policy without a task limit runs without it.
	caps.Controls[policy.ControlNoNestedUserns] = policy.Control{Enforced: true}
	n, unapplied, violations := policy.Resolve(policy.Policy{Version: policy.Version2}, policy.BuiltinCeiling(), caps)
	if len(violations) != 0 || n.Limits.PIDs != nil {
		t.Fatalf("a policy that names no task limit: %v, pids %v", violations, n.Limits.PIDs)
	}
	var dropped bool
	for _, u := range unapplied {
		dropped = dropped || u.Key == policy.KeyLimitPIDs
	}
	if !dropped {
		t.Errorf("unapplied %v: the default task limit is dropped visibly", unapplied)
	}
}
