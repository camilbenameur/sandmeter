//go:build linux

package native

import (
	"context"
	"errors"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/cgroup"
	"github.com/camilbenameur/sandmeter/internal/hostprobe"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/internal/sandbox/sandboxtest"
	"github.com/camilbenameur/sandmeter/policy"
)

func TestNewBackendChecksItsConfig(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  Config
		ok   bool
	}{
		{"absolute parent", Config{CgroupParent: "/sys/fs/cgroup/sandmeter"}, true},
		{"with a budget", Config{CgroupParent: "/sys/fs/cgroup/sandmeter", SandboxBudget: 4}, true},
		{"no parent: there is no default", Config{}, false},
		{"relative parent", Config{CgroupParent: "sandmeter"}, false},
		{"unclean parent", Config{CgroupParent: "/sys/fs/cgroup/../x"}, false},
		{"negative budget", Config{CgroupParent: "/sys/fs/cgroup/sandmeter", SandboxBudget: -1}, false},
	} {
		b, err := NewBackend(tc.cfg)
		if tc.ok != (err == nil) {
			t.Errorf("%s: %v", tc.name, err)
		}
		if !tc.ok && !errors.Is(err, sandbox.ErrInvalid) {
			t.Errorf("%s: %v does not wrap ErrInvalid", tc.name, err)
		}
		if tc.ok && b == nil {
			t.Errorf("%s: no backend", tc.name)
		}
	}
	b, _ := NewBackend(Config{CgroupParent: "/sys/fs/cgroup/sandmeter"})
	if got := b.(*nativeBackend).cfg.SandboxBudget; got != 16 {
		t.Errorf("default budget %d, want 16", got)
	}
}

func TestInfo(t *testing.T) {
	b, _ := NewBackend(Config{CgroupParent: "/sys/fs/cgroup/sandmeter"})
	info := b.Info()
	if info.Name != policy.BackendNative || info.Scope != sandbox.ScopeInitAndWorkload || info.Version != "" {
		t.Errorf("%+v", info)
	}
}

func TestStartRefusesBeforeItTouchesTheHost(t *testing.T) {
	b, _ := NewBackend(Config{CgroupParent: "/nonexistent/cgroup/parent"})
	ctx := context.Background()

	bad := sandboxtest.NewSpec(t)
	bad.Workdir = ""
	if _, err := b.Start(ctx, bad); !errors.Is(err, sandbox.ErrInvalid) {
		t.Errorf("a Spec without a working directory: %v", err)
	}

	proxy := sandboxtest.NewSpec(t)
	proxy.Network = sandbox.Network{Mode: sandbox.NetworkProxy}
	_, err := b.Start(ctx, proxy)
	if !errors.Is(err, sandbox.ErrUnsupported) || !errors.Is(err, sandbox.ErrNotBuilt) {
		t.Errorf("the proxy network: %v, want ErrUnsupported and ErrNotBuilt", err)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := b.Start(cancelled, sandboxtest.NewSpec(t)); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled context: %v", err)
	}
}

func TestCapabilitiesComeFromTheReport(t *testing.T) {
	b, _ := NewBackend(Config{CgroupParent: "/sys/fs/cgroup/sandmeter"})

	caps := b.Capabilities(sandboxtest.PassingReport())
	if caps.Backend != policy.BackendNative || !caps.Usable() {
		t.Fatalf("with a passing report: %+v", caps)
	}
	for _, id := range policy.Controls {
		got := caps.Control(id)
		if id == policy.ControlNetworkProxy {
			if got.Enforced || got.Reason == "" {
				t.Errorf("%s: %+v, want it withdrawn with a reason", id, got)
			}
			continue
		}
		if !got.Enforced {
			t.Errorf("%s is not enforced with a passing report: %s", id, got.Reason)
		}
	}
	if caps.MinMemoryBytes != 16<<20 || caps.MinPIDs != 1 || caps.MinCPUMillis != cgroup.MinCPUMillis {
		t.Errorf("minimums: memory %d, pids %d, cpu %d", caps.MinMemoryBytes, caps.MinPIDs, caps.MinCPUMillis)
	}

	// A report with nothing in it turns nothing on.
	none := b.Capabilities(hostprobe.Blank())
	for _, id := range policy.Controls {
		if none.Control(id).Enforced {
			t.Errorf("%s is enforced although no check ran", id)
		}
	}
	if none.Usable() {
		t.Error("the backend is usable on a host nothing was checked on")
	}

	// A check that says no takes its controls away, and only those.
	failing := sandboxtest.PassingReport()
	failing.Set(hostprobe.Check{ID: hostprobe.CheckUsernsLimit, Outcome: hostprobe.No, Detail: "the limit did not hold", Fix: "x"})
	caps = b.Capabilities(failing)
	if caps.Control(policy.ControlNoNestedUserns).Enforced {
		t.Error("nested user namespaces are said refused although the trial said no")
	}
	if caps.Usable() {
		t.Error("the backend is usable although a required check said no")
	}
	if !caps.Control(policy.ControlCPU).Enforced {
		t.Error("an unrelated control was withdrawn")
	}

	// A trial that was never supplied reads Unknown, and so does the control.
	unknown := sandboxtest.PassingReport()
	unknown.Set(hostprobe.Check{ID: hostprobe.CheckUsernsLimit, Outcome: hostprobe.Unknown, Detail: "no trial"})
	if b.Capabilities(unknown).Control(policy.ControlNoNestedUserns).Enforced {
		t.Error("an unknown answer enforces the control")
	}
}

func TestTrialsSupplyOnlyTheUsernsLimit(t *testing.T) {
	trials := Trials(100000)
	if _, ok := trials[hostprobe.CheckUsernsLimit]; !ok || len(trials) != 1 {
		t.Fatalf("trials: %v", trials)
	}
	// Without a trial the other native check reads Unknown, and the proxy
	// control stays withdrawn.
	if got := trials.Answer(context.Background(), hostprobe.CheckProxyListener); got.Outcome != hostprobe.Unknown {
		t.Errorf("the proxy listener: %+v", got)
	}
}

func TestJudgeUsernsTrial(t *testing.T) {
	yes := trialResult{Before: "15000", Write: "ok", After: "0", Create: "ENOSPC", Raise: "EACCES", AfterRaise: "0", CreateBare: "ENOSPC"}
	with := func(f func(*trialResult)) trialResult { r := yes; f(&r); return r }
	for _, tc := range []struct {
		name string
		r    trialResult
		want hostprobe.Outcome
	}{
		{"everything held", yes, hostprobe.Yes},
		{"raise refused with EPERM", with(func(r *trialResult) { r.Raise = "EPERM" }), hostprobe.Yes},
		{"refused to run", trialResult{Refused: "it is process 2"}, hostprobe.Unknown},
		{"stopped early", trialResult{Failed: "mounting a procfs: EPERM"}, hostprobe.No},
		{"write refused", with(func(r *trialResult) { r.Write = "EACCES" }), hostprobe.No},
		{"limit not 0 afterwards", with(func(r *trialResult) { r.After = "15000" }), hostprobe.No},
		{"namespace created with capabilities", with(func(r *trialResult) { r.Create = "created" }), hostprobe.No},
		{"namespace created without capabilities", with(func(r *trialResult) { r.CreateBare = "created" }), hostprobe.No},
		{"refused for another reason than the limit", with(func(r *trialResult) { r.Create = "EPERM" }), hostprobe.No},
		{"limit raised again", with(func(r *trialResult) { r.Raise = "ok" }), hostprobe.No},
		{"limit changed although the raise was refused", with(func(r *trialResult) { r.AfterRaise = "15000" }), hostprobe.No},
		{"nothing answered", trialResult{}, hostprobe.No},
	} {
		got := judgeUsernsTrial(tc.r)
		if got.Outcome != tc.want || got.ID != hostprobe.CheckUsernsLimit {
			t.Errorf("%s: %+v, want %s", tc.name, got, tc.want)
		}
		if got.Outcome == hostprobe.No && got.Fix == "" {
			t.Errorf("%s: no fix", tc.name)
		}
	}
}
