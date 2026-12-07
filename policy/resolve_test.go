package policy

import (
	"math/rand/v2"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// enforcingAll is a backend that enforces every control and has no minimum.
func enforcingAll() Capabilities {
	controls := map[ControlID]Control{}
	for _, id := range Controls {
		controls[id] = Control{Enforced: true}
	}
	return Capabilities{Backend: BackendNative, Controls: controls}
}

// without returns caps with some controls reported as not enforced.
func without(caps Capabilities, reason string, ids ...ControlID) Capabilities {
	controls := map[ControlID]Control{}
	for id, c := range caps.Controls {
		controls[id] = c
	}
	for _, id := range ids {
		controls[id] = Control{Reason: reason}
	}
	caps.Controls = controls
	return caps
}

func mustParse(t *testing.T, doc string) Policy {
	t.Helper()
	p, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("%v\n%s", err, doc)
	}
	return p
}

func mustResolve(t *testing.T, p Policy, c Ceiling, caps Capabilities) (Normal, []Unapplied) {
	t.Helper()
	n, unapplied, vs := Resolve(p, c, caps)
	if len(vs) != 0 {
		t.Fatalf("the policy is refused:\n%s", vs)
	}
	return n, unapplied
}

func canonical(t *testing.T, n Normal) string {
	t.Helper()
	b, err := n.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestUnsetIsTheDefaultNeverUnlimited: a file that says nothing gets every
// built-in limit, under any ceiling, and the default lowered to the ceiling
// where the ceiling is under it.
func TestUnsetIsTheDefaultNeverUnlimited(t *testing.T) {
	const want = `{"version":2,"limits":{"cpu_millis":1000,"memory_bytes":536870912,"pids":256,"wall_ns":60000000000,"disk_bytes":null},"storage":{"upper":"disk"},"network":{"mode":"none","allow":[]},"filesystem":{"read_only_root":true},"syscalls":{"profile":"default"},"process":{"env":{},"env_pass":[],"workdir":""},"workspace":{"exclude":[]},"defaults_not_applied":[]}`
	for name, c := range map[string]Ceiling{"built-in": BuiltinCeiling(), "empty": {}, "wide": wideCeiling()} {
		for pname, p := range map[string]Policy{"zero": {}, "empty v2": {Version: 2}, "empty v1 file": mustParse(t, ""), "the default": Default()} {
			n, unapplied := mustResolve(t, p, c, enforcingAll())
			if got := canonical(t, n); got != want || len(unapplied) != 0 {
				t.Errorf("%s policy under the %s ceiling:\n %s\nwant\n %s", pname, name, got, want)
			}
		}
	}

	// A ceiling under the defaults lowers them.
	c := Ceiling{Limits: Limits{CPU: Num(0.25), Memory: "64MiB", PIDs: Num(32), Wall: "10s"}, Filesystem: Filesystem{ReadOnlyRoot: boolp(true)}, Syscalls: Syscalls{Profile: ProfileDefault}}
	n, _ := mustResolve(t, Policy{}, c, enforcingAll())
	if got, want := n.Limits, (NormalLimits{CPUMillis: int64p(250), MemoryBytes: int64p(64 << 20), PIDs: int64p(32), WallNanos: int64p(10e9)}); !reflect.DeepEqual(got, want) {
		t.Errorf("defaults under a low ceiling: %s", canonical(t, n))
	}

	// The quota of a tmpfs layer has no default of its own: it is the
	// ceiling's, and none only if the ceiling says "unlimited".
	tmpfs := Policy{Storage: Storage{Upper: UpperTmpfs}}
	n, _ = mustResolve(t, tmpfs, BuiltinCeiling(), enforcingAll())
	if n.Limits.DiskBytes == nil || *n.Limits.DiskBytes != 512<<20 || n.Storage.Upper != UpperTmpfs {
		t.Errorf("a tmpfs layer without a quota of its own: %s", canonical(t, n))
	}
	// Under an unlimited ceiling the quota is the memory limit in force,
	// which the tmpfs is charged to: never a tmpfs without a size while
	// memory has one. A larger ceiling quota is lowered to it too, and a
	// quota the file wrote is kept.
	n, _ = mustResolve(t, tmpfs, wideCeiling(), enforcingAll())
	if n.Limits.DiskBytes == nil || *n.Limits.DiskBytes != 512<<20 {
		t.Errorf("a tmpfs layer under an unlimited ceiling: %s", canonical(t, n))
	}
	small := Policy{Storage: Storage{Upper: UpperTmpfs}, Limits: Limits{Memory: "100MiB"}}
	n, _ = mustResolve(t, small, BuiltinCeiling(), enforcingAll())
	if n.Limits.DiskBytes == nil || *n.Limits.DiskBytes != 100<<20 {
		t.Errorf("a quota above the memory limit it is charged to: %s", canonical(t, n))
	}
	written := Policy{Storage: Storage{Upper: UpperTmpfs}, Limits: Limits{Memory: "100MiB", Disk: "300MiB"}}
	n, _ = mustResolve(t, written, BuiltinCeiling(), enforcingAll())
	if n.Limits.DiskBytes == nil || *n.Limits.DiskBytes != 300<<20 {
		t.Errorf("a quota the file wrote: %s", canonical(t, n))
	}
	both := Policy{Storage: Storage{Upper: UpperTmpfs}, Limits: Limits{Memory: Unlimited}}
	n, _ = mustResolve(t, both, wideCeiling(), enforcingAll())
	if n.Limits.DiskBytes != nil {
		t.Errorf("no memory limit and an unlimited ceiling: %s", canonical(t, n))
	}
	n, _ = mustResolve(t, Policy{}, wideCeiling(), enforcingAll())
	if n.Limits.DiskBytes != nil || n.Storage.Upper != UpperDisk {
		t.Errorf("no tmpfs layer was asked for: %s", canonical(t, n))
	}
}

func TestResolveWritesOutWhatTheFileSets(t *testing.T) {
	p := mustParse(t, `
version = 2
[limits]
cpu = 0.57
memory = "1GiB"
pids = "unlimited"
wall = "1h30m"
disk = "64M"
[storage]
upper = "tmpfs"
[network]
mode = "proxy"
allow = ["PyPI.org.", "pypi.org:443", "*.pythonhosted.org", "192.0.2.7:8443/tls", "files.example.org:80"]
[filesystem]
read_only_root = false
[syscalls]
profile = "compat"
[process]
env = { Z = "last", A = "first" }
env_pass = ["NPM_TOKEN", "CI", "NPM_TOKEN"]
workdir = "/workspace"
[workspace]
exclude = ["node_modules/", ".env", "node_modules/"]
`)
	c := wideCeiling()
	c.Network.Allow = []string{"pypi.org", "*.pythonhosted.org", "192.0.2.7:8443", "*.example.org:80"}
	n, unapplied := mustResolve(t, p, c, enforcingAll())
	const want = `{"version":2,"limits":{"cpu_millis":570,"memory_bytes":1073741824,"pids":null,"wall_ns":5400000000000,"disk_bytes":67108864},"storage":{"upper":"tmpfs"},"network":{"mode":"proxy","allow":["*.pythonhosted.org:443","192.0.2.7:8443/tls","files.example.org:80","pypi.org:443"]},"filesystem":{"read_only_root":false},"syscalls":{"profile":"compat"},"process":{"env":{"A":"first","Z":"last"},"env_pass":["CI","NPM_TOKEN"],"workdir":"/workspace"},"workspace":{"exclude":["node_modules/",".env","node_modules/"]},"defaults_not_applied":[]}`
	if got := canonical(t, n); got != want || len(unapplied) != 0 {
		t.Errorf("policy in force\n %s\nwant\n %s", got, want)
	}
}

// TestHashDoesNotDependOnSpelling: the hash names what is in force, however
// the file wrote it.
func TestHashDoesNotDependOnSpelling(t *testing.T) {
	hash := func(doc string) string {
		t.Helper()
		n, _ := mustResolve(t, mustParse(t, doc), wideCeiling(), enforcingAll())
		h, err := n.Hash()
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	base := hash("version = 2\n[limits]\nmemory = \"512MiB\"\n")
	for _, doc := range []string{
		"version = 2\n[limits]\nmemory = \"512M\"\n",
		"version = 2\n[limits]\nmemory = 536870912\n",
		"version = 2\n[limits]\nmemory = \"536870912\"\n",
		"version = 2\n[limits]\nmemory = \"524288KiB\"\ncpu = 1.0\nwall = \"1m\"\npids = 256.0\n",
		"version = 2\n",
		"",
		"[limits]\nmemory = \"512MiB\"\n[syscalls]\nfilter = \"default\"\n",
	} {
		if got := hash(doc); got != base {
			t.Errorf("%q hashes to %s, and 512MiB to %s", doc, got, base)
		}
	}
	if got := hash("version = 2\n[limits]\nmemory = \"513MiB\"\n"); got == base {
		t.Error("one changed limit left the hash unchanged")
	}

	const proxy = "version = 2\n[network]\nmode = \"proxy\"\nallow = "
	order := hash(proxy + `["a.example.org", "b.example.org:80", "*.c.example.org"]` + "\n")
	for _, list := range []string{
		`["*.c.example.org", "b.example.org:80", "a.example.org"]`,
		`["B.example.org.:80", "a.example.org:443", "*.C.example.ORG", "a.example.org"]`,
	} {
		if got := hash(proxy + list + "\n"); got != order {
			t.Errorf("the list %s hashes to %s, another order of it to %s", list, got, order)
		}
	}
	if got := hash(proxy + `["a.example.org", "b.example.org:80"]` + "\n"); got == order {
		t.Error("one entry less left the hash unchanged")
	}

	env := hash("version = 2\n[process]\nenv = { A = \"1\", B = \"2\" }\nenv_pass = [\"CI\", \"NPM_TOKEN\"]\n")
	if got := hash("version = 2\n[process]\nenv_pass = [\"NPM_TOKEN\", \"CI\", \"CI\"]\nenv = { B = \"2\", A = \"1\" }\n"); got != env {
		t.Error("the order of the variables changed the hash")
	}
}

// TestV1DefaultFileIsTheV2Default: a policy file written for the first
// release is in force as the same bytes as its v2 form.
func TestV1DefaultFileIsTheV2Default(t *testing.T) {
	v1, _ := mustResolve(t, mustParse(t, defaultV1), BuiltinCeiling(), enforcingAll())
	v2, _ := mustResolve(t, mustParse(t, defaultV2), BuiltinCeiling(), enforcingAll())
	def, _ := mustResolve(t, Default(), BuiltinCeiling(), enforcingAll())
	if canonical(t, v1) != canonical(t, v2) || canonical(t, v2) != canonical(t, def) {
		t.Errorf("v1 file\n %s\nv2 file\n %s\nDefault()\n %s", canonical(t, v1), canonical(t, v2), canonical(t, def))
	}
	if !reflect.DeepEqual(mustParse(t, defaultV2), Default()) {
		t.Errorf("the v2 default file reads as %+v", mustParse(t, defaultV2))
	}
}

// TestSettingNeedsItsControl: what a file sets is a demand. A backend that
// does not enforce it refuses the policy, with its reason.
func TestSettingNeedsItsControl(t *testing.T) {
	const why = "the probe could not write the controller file"
	writable := Filesystem{ReadOnlyRoot: boolp(false)}
	for _, tc := range []struct {
		name    string
		policy  Policy
		missing ControlID
		key     string // empty when the policy needs no such control
	}{
		{"cpu", Policy{Limits: Limits{CPU: Num(0.5)}}, ControlCPU, "limits.cpu"},
		{"memory", Policy{Limits: Limits{Memory: "64MiB"}}, ControlMemory, "limits.memory"},
		{"pids", Policy{Limits: Limits{PIDs: Num(16)}}, ControlPIDs, "limits.pids"},
		{"wall", Policy{Limits: Limits{Wall: "5s"}}, ControlWall, "limits.wall"},
		{"an unlimited cpu needs none", Policy{Limits: Limits{CPU: NoLimit()}}, ControlCPU, ""},
		{"an unlimited memory needs none", Policy{Limits: Limits{Memory: Unlimited}}, ControlMemory, ""},
		{"tmpfs", Policy{Storage: Storage{Upper: UpperTmpfs}}, ControlTmpfsUpper, "storage.upper"},
		{"no tmpfs", Policy{Storage: Storage{Upper: UpperDisk}}, ControlTmpfsUpper, ""},
		{"proxy", Policy{Network: Network{Mode: NetworkProxy, Allow: []string{"example.org"}}}, ControlNetworkProxy, "network.mode"},
		{"proxy does not need the closed network", Policy{Network: Network{Mode: NetworkProxy, Allow: []string{"example.org"}}}, ControlNetworkNone, ""},
		{"none", Policy{Network: Network{Mode: NetworkNone}}, ControlNetworkNone, "network.mode"},
		{"read-only root", Policy{Filesystem: Filesystem{ReadOnlyRoot: boolp(true)}}, ControlReadOnlyRoot, "filesystem.read_only_root"},
		{"a writable root needs none", Policy{Filesystem: writable}, ControlReadOnlyRoot, ""},
		{"default profile", Policy{Syscalls: Syscalls{Profile: ProfileDefault}}, ControlSyscallDefault, "syscalls.profile"},
		{"compat profile", Policy{Syscalls: Syscalls{Profile: ProfileCompat}}, ControlSyscallCompat, "syscalls.profile"},
		{"compat does not need the default filter", Policy{Syscalls: Syscalls{Profile: ProfileCompat}}, ControlSyscallDefault, ""},
		{"no filter needs none", Policy{Syscalls: Syscalls{Profile: ProfileOff}}, ControlSyscallCompat, ""},
		// Defaults that are protections are demands too, written or not.
		{"the default network", Policy{}, ControlNetworkNone, "network.mode"},
		{"the default root", Policy{}, ControlReadOnlyRoot, "filesystem.read_only_root"},
		{"the default profile", Policy{}, ControlSyscallDefault, "syscalls.profile"},
		// What every session needs.
		{"the free-space floor", Policy{}, ControlDiskFloor, "storage.floor"},
		{"no nested user namespace", Policy{Syscalls: Syscalls{Profile: ProfileOff}}, ControlNoNestedUserns, "userns.nested"},
		// What only some operations need is not asked of a policy.
		{"workspace", Policy{}, ControlWorkspace, ""},
		{"snapshot", Policy{}, ControlSnapshot, ""},
	} {
		n, unapplied, vs := Resolve(tc.policy, wideCeiling(), without(enforcingAll(), why, tc.missing))
		if tc.key == "" {
			if len(vs) != 0 {
				t.Errorf("%s: refused without %s:\n%s", tc.name, tc.missing, vs)
			}
			continue
		}
		if len(vs) != 1 || vs[0].Key != tc.key || vs[0].Reason != why {
			t.Errorf("%s: without %s the violations are\n%s\nwant one, %s: %s", tc.name, tc.missing, lines(vs), tc.key, why)
		}
		if !reflect.DeepEqual(n, Normal{}) || unapplied != nil {
			t.Errorf("%s: a refused policy left %+v, %v behind", tc.name, n, unapplied)
		}
	}

	// The quota and the layer it lives on ask for the same control: each
	// key that was written is named.
	_, _, vs := Resolve(Policy{Storage: Storage{Upper: UpperTmpfs}, Limits: Limits{Disk: "64MiB"}}, wideCeiling(), without(enforcingAll(), why, ControlTmpfsUpper))
	if got := strings.Join(vs.Keys(), " "); got != "limits.disk storage.upper" {
		t.Errorf("a quota on a tmpfs layer that is not enforced violates %q", got)
	}
	// A backend that reports nothing enforces nothing.
	_, _, vs = Resolve(Default(), BuiltinCeiling(), Capabilities{Backend: BackendGVisor})
	if got := strings.Join(vs.Keys(), " "); got != "limits.cpu limits.memory limits.pids limits.wall network.mode filesystem.read_only_root syscalls.profile storage.floor userns.nested" {
		t.Errorf("under a backend that reports nothing the default policy violates %q", got)
	}
}

// TestDefaultLimitThatCannotBeEnforcedIsNotApplied is the rule that lets a
// policy silent on a limit run on a backend without that control, and that
// keeps the absence visible.
func TestDefaultLimitThatCannotBeEnforcedIsNotApplied(t *testing.T) {
	const why = "the host limit counts the runtime's threads, not the sandbox's tasks"
	caps := without(enforcingAll(), why, ControlPIDs)
	caps.Backend = BackendGVisor

	// The file sets the limit: one violation, with the backend's reason.
	set := mustParse(t, "version = 2\n[limits]\npids = 64\n")
	n, unapplied, vs := Resolve(set, BuiltinCeiling(), caps)
	if len(vs) != 1 || vs[0] != (Violation{Key: KeyLimitPIDs, Reason: why}) || unapplied != nil || !reflect.DeepEqual(n, Normal{}) {
		t.Fatalf("a policy that sets limits.pids: %+v, %v,\n%s", n, unapplied, lines(vs))
	}

	// The same file without the key runs, without the limit, and says so.
	silent := mustParse(t, "version = 2\n")
	n, unapplied = mustResolve(t, silent, BuiltinCeiling(), caps)
	if n.Limits.PIDs != nil {
		t.Errorf("the task limit is %d on a backend that cannot enforce it", *n.Limits.PIDs)
	}
	if !reflect.DeepEqual(n.DefaultsNotApplied, []string{KeyLimitPIDs}) {
		t.Errorf("defaults not applied: %q", n.DefaultsNotApplied)
	}
	if !reflect.DeepEqual(unapplied, []Unapplied{{Key: KeyLimitPIDs, Control: ControlPIDs, Reason: why}}) {
		t.Errorf("unapplied: %+v", unapplied)
	}
	if n.Limits.CPUMillis == nil || n.Limits.MemoryBytes == nil || n.Limits.WallNanos == nil {
		t.Errorf("the other defaults went with it: %s", canonical(t, n))
	}
	if !strings.Contains(canonical(t, n), `"pids":null`) || !strings.Contains(canonical(t, n), `"defaults_not_applied":["limits.pids"]`) {
		t.Errorf("the policy in force does not say it: %s", canonical(t, n))
	}
	// The record of a command lists the control as not enforced.
	found := false
	for _, s := range n.ControlStates(caps, unapplied) {
		if s.ID == ControlPIDs {
			found = !s.Enforced && s.Reason == why
		}
	}
	if !found {
		t.Error("the control of the default that was not applied is not among the control states")
	}
	// It is another policy in force than on a backend that has the limit.
	full, _ := mustResolve(t, silent, BuiltinCeiling(), enforcingAll())
	if canonical(t, full) == canonical(t, n) {
		t.Error("the policy in force is the same bytes with and without the task limit")
	}

	// "unlimited", asked and granted, is not a default that was dropped.
	n, unapplied = mustResolve(t, Policy{Limits: Limits{PIDs: NoLimit()}}, wideCeiling(), caps)
	if n.Limits.PIDs != nil || len(n.DefaultsNotApplied) != 0 || len(unapplied) != 0 {
		t.Errorf("an unlimited task limit: %s, %v", canonical(t, n), unapplied)
	}

	// Every one of the four limits follows the rule, and the two lists
	// name the same keys in the same order.
	none := without(enforcingAll(), why, ControlWall, ControlPIDs, ControlCPU, ControlMemory)
	n, unapplied = mustResolve(t, Policy{}, BuiltinCeiling(), none)
	want := []string{KeyLimitCPU, KeyLimitMemory, KeyLimitPIDs, KeyLimitWall}
	if !reflect.DeepEqual(n.DefaultsNotApplied, want) || n.Limits != (NormalLimits{}) {
		t.Errorf("no limit is enforced: %s", canonical(t, n))
	}
	for i, u := range unapplied {
		if i >= len(want) || u.Key != want[i] || string(u.Control) != want[i] || u.Reason != why {
			t.Errorf("unapplied[%d] = %+v", i, u)
		}
	}
	if len(unapplied) != len(want) {
		t.Errorf("unapplied: %+v", unapplied)
	}
}

func TestLimitUnderTheBackendsMinimumIsRefused(t *testing.T) {
	caps := enforcingAll()
	caps.MinCPUMillis, caps.MinMemoryBytes, caps.MinPIDs = 10, 6<<20, 2

	for _, p := range []Policy{
		{Limits: Limits{CPU: Num(0.01), Memory: "6MiB", PIDs: Num(2)}},
		{Limits: Limits{CPU: NoLimit(), Memory: Unlimited, PIDs: NoLimit()}},
		{},
	} {
		if _, _, vs := Resolve(p, wideCeiling(), caps); len(vs) != 0 {
			t.Errorf("%+v is refused:\n%s", p.Limits, vs)
		}
	}

	_, _, vs := Resolve(Policy{Limits: Limits{CPU: Num(0.009), Memory: "5MiB", PIDs: Num(1)}}, wideCeiling(), caps)
	const want = `limits.cpu: 9 thousandths of a core is under 10 thousandths of a core, the smallest value the native backend can run with
limits.memory: 5242880 bytes is under 6291456 bytes, the smallest value the native backend can run with
limits.pids: 1 tasks is under 2 tasks, the smallest value the native backend can run with`
	if vs.Error() != want {
		t.Errorf("limits under the minimums:\n%s\nwant\n%s", lines(vs), want)
	}

	// A ceiling so low that the default, lowered to it, cannot run.
	low := Ceiling{Limits: Limits{Memory: "4MiB"}}
	_, _, vs = Resolve(Policy{}, low, caps)
	if len(vs) != 1 || vs[0].Key != KeyLimitMemory || !strings.Contains(vs[0].Reason, "the ceiling leaves no value to run under") {
		t.Errorf("a default under the minimum:\n%s", lines(vs))
	}
	// A default that is not applied has no minimum to meet.
	if _, _, vs = Resolve(Policy{}, low, without(caps, "no memory controller", ControlMemory)); len(vs) != 0 {
		t.Errorf("a default that is not applied is held to the minimum:\n%s", vs)
	}
}

// TestEveryDefaultIsLoweredToTheCeiling resolves an empty policy against a
// default policy that is wide in every key, which today's is not: whatever
// the defaults become, a key that a file leaves out never gets more than
// the ceiling grants.
func TestEveryDefaultIsLoweredToTheCeiling(t *testing.T) {
	wide := Policy{
		Version:    Version2,
		Limits:     Limits{CPU: NoLimit(), Memory: "8GiB", PIDs: Num(4096), Wall: "1h", Disk: "4GiB"},
		Storage:    Storage{Upper: UpperTmpfs},
		Network:    Network{Mode: NetworkProxy, Allow: []string{"a.example.org", "b.example.org"}},
		Filesystem: Filesystem{ReadOnlyRoot: boolp(false)},
		Syscalls:   Syscalls{Profile: ProfileOff},
	}
	for _, tc := range []struct {
		name    string
		ceiling Ceiling
		want    string
	}{
		{
			"the built-in ceiling", BuiltinCeiling(),
			`{"version":2,"limits":{"cpu_millis":1000,"memory_bytes":536870912,"pids":256,"wall_ns":60000000000,"disk_bytes":536870912},"storage":{"upper":"tmpfs"},"network":{"mode":"none","allow":[]},"filesystem":{"read_only_root":false},"syscalls":{"profile":"compat"},`,
		},
		{
			"a strict ceiling",
			Ceiling{
				Storage:    Storage{Upper: UpperDisk},
				Network:    Network{Mode: NetworkProxy, Allow: []string{"a.example.org"}},
				Filesystem: Filesystem{ReadOnlyRoot: boolp(true)},
				Syscalls:   Syscalls{Profile: ProfileDefault},
			},
			// One of the two default destinations is not granted: the
			// default network is not applied in part.
			`{"version":2,"limits":{"cpu_millis":1000,"memory_bytes":536870912,"pids":256,"wall_ns":60000000000,"disk_bytes":null},"storage":{"upper":"disk"},"network":{"mode":"none","allow":[]},"filesystem":{"read_only_root":true},"syscalls":{"profile":"default"},`,
		},
		{
			"a ceiling that grants it all", wideCeiling(),
			`{"version":2,"limits":{"cpu_millis":null,"memory_bytes":8589934592,"pids":4096,"wall_ns":3600000000000,"disk_bytes":4294967296},"storage":{"upper":"tmpfs"},"network":{"mode":"proxy","allow":["a.example.org:443","b.example.org:443"]},"filesystem":{"read_only_root":false},"syscalls":{"profile":"off"},`,
		},
	} {
		n, unapplied, vs := resolve(wide, Policy{}, tc.ceiling, enforcingAll())
		if len(vs) != 0 || len(unapplied) != 0 {
			t.Errorf("%s: %v\n%s", tc.name, unapplied, vs)
			continue
		}
		if got := canonical(t, n); !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s: in force\n %s\nwant\n %s", tc.name, got, tc.want)
		}
		checkUnderCeiling(t, n, tc.ceiling)
		if again := Within(policyOf(n), tc.ceiling); len(again) != 0 {
			t.Errorf("%s: the policy in force is not within the ceiling:\n%s", tc.name, again)
		}
	}
}

func TestBackendThatCannotRunRefusesEveryPolicy(t *testing.T) {
	caps := enforcingAll()
	caps.Problems = []Problem{
		{ID: "kernel", Detail: "the kernel is 5.15, under 6.1", Fix: "upgrade the kernel"},
		{ID: "cgroup.v2"},
	}
	n, unapplied, vs := Resolve(Default(), BuiltinCeiling(), caps)
	const want = `backend: the native backend cannot run on this host: the kernel is 5.15, under 6.1 (upgrade the kernel)
backend: the native backend cannot run on this host: the host check cgroup.v2 failed`
	if vs.Error() != want || unapplied != nil || !reflect.DeepEqual(n, Normal{}) {
		t.Errorf("Resolve = %+v, %v,\n%s\nwant\n%s", n, unapplied, lines(vs), want)
	}
	// With what the policy itself has wrong, after the backend's problems.
	_, _, vs = Resolve(Policy{Limits: Limits{CPU: Num(2)}}, BuiltinCeiling(), caps)
	if got := strings.Join(vs.Keys(), " "); got != "backend backend limits.cpu" {
		t.Errorf("keys %q", got)
	}
}

// policyOf writes a policy in force back as a policy file would say it.
func policyOf(n Normal) Policy {
	num := func(v *int64, per float64) Number {
		if v == nil {
			return NoLimit()
		}
		return Num(float64(*v) / per)
	}
	text := func(v *int64, format func(int64) string) string {
		if v == nil {
			return Unlimited
		}
		return format(*v)
	}
	decimal := func(v int64) string { return strconv.FormatInt(v, 10) }
	p := Policy{
		Version: Version2,
		Limits: Limits{
			CPU:    num(n.Limits.CPUMillis, 1000),
			Memory: text(n.Limits.MemoryBytes, decimal),
			PIDs:   num(n.Limits.PIDs, 1),
			Wall:   text(n.Limits.WallNanos, func(v int64) string { return time.Duration(v).String() }),
		},
		Storage:    n.Storage,
		Network:    Network{Mode: n.Network.Mode},
		Filesystem: Filesystem{ReadOnlyRoot: &n.Filesystem.ReadOnlyRoot},
		Syscalls:   n.Syscalls,
		Process:    Process{Env: n.Process.Env, EnvPass: n.Process.EnvPass, Workdir: n.Process.Workdir},
		Workspace:  Workspace{Exclude: n.Workspace.Exclude},
	}
	if n.Storage.Upper == UpperTmpfs {
		p.Limits.Disk = text(n.Limits.DiskBytes, decimal)
	}
	for _, d := range n.Network.Allow {
		p.Network.Allow = append(p.Network.Allow, d.String())
	}
	return p
}

// generator draws policies and ceilings from small pools, so that a fair
// share of the pairs are within and a fair share are not. A policy leaves
// most keys out, as real ones do; a ceiling is wide more often than not.
type generator struct{ r *rand.Rand }

func (g generator) pick(options ...string) string { return options[g.r.IntN(len(options))] }

// chance is true n times out of ten.
func (g generator) chance(n int) bool { return g.r.IntN(10) < n }

// number returns an unset Number unset times out of ten, the word unlimited
// times out of ten, and otherwise one of the values.
func (g generator) number(unset, unlimited int, values ...float64) Number {
	switch i := g.r.IntN(10); {
	case i < unset:
		return Number{}
	case i < unset+unlimited:
		return NoLimit()
	}
	return Num(values[g.r.IntN(len(values))])
}

func (g generator) text(unset, unlimited int, values ...string) string {
	switch i := g.r.IntN(10); {
	case i < unset:
		return ""
	case i < unset+unlimited:
		return Unlimited
	}
	return g.pick(values...)
}

func (g generator) limits(unset, unlimited int) Limits {
	return Limits{
		CPU:    g.number(unset, unlimited, 0.001, 0.25, 0.5, 1, 1.0005, 2, 64, 1024),
		Memory: g.text(unset, unlimited, "4MiB", "64M", "512MiB", "536870912", "1GiB", "1TiB"),
		PIDs:   g.number(unset, unlimited, 1, 16, 256, 257, 4096, 4194304),
		Wall:   g.text(unset, unlimited, "1ns", "5s", "60s", "1m", "1h", "168h"),
		Disk:   g.text(unset, unlimited, "1MiB", "64MiB", "512MiB", "8GiB"),
	}
}

// subset keeps each element of pool n times out of ten, in a random order.
func (g generator) subset(n int, pool ...string) []string {
	var out []string
	for _, s := range pool {
		if g.chance(n) {
			out = append(out, s)
		}
	}
	g.r.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

var destPool = []string{
	"example.org", "api.example.org", "*.example.org", "*.api.example.org", "a.b.example.org:80", "*.example.org:80",
	"*.example.org/raw", "api.example.org/raw", "api.example.org:80/tls", "192.0.2.7", "192.0.2.7:8443", "example.com", "*.example.com:8443",
}

func (g generator) policy() Policy {
	p := Policy{Version: Version2, Limits: g.limits(7, 1)}
	if g.chance(3) {
		p.Storage.Upper = g.pick(UpperDisk, UpperTmpfs)
	}
	if p.Storage.Upper != UpperTmpfs {
		p.Limits.Disk = ""
	}
	if g.chance(4) {
		p.Network.Mode = g.pick(NetworkNone, NetworkProxy)
	}
	if p.Network.Mode == NetworkProxy {
		p.Network.Allow = g.subset(2, destPool...)
		if len(p.Network.Allow) == 0 {
			p.Network.Allow = []string{g.pick(destPool...)}
		}
	}
	if g.chance(3) {
		p.Filesystem.ReadOnlyRoot = boolp(g.chance(5))
	}
	if g.chance(3) {
		p.Syscalls.Profile = g.pick(ProfileDefault, ProfileCompat, ProfileOff)
	}
	if g.chance(2) {
		p.Process.EnvPass = g.subset(4, "CI", "NPM_TOKEN", "HOME")
	}
	return p
}

func (g generator) ceiling() Ceiling {
	c := Ceiling{Limits: g.limits(2, 4)}
	if g.chance(8) {
		c.Storage.Upper = g.pick(UpperDisk, UpperTmpfs, UpperTmpfs)
	}
	if g.chance(7) {
		c.Network = Network{Mode: NetworkProxy, Allow: g.subset(7, destPool...)}
		if len(c.Network.Allow) == 0 {
			c.Network.Allow = []string{g.pick(destPool...)}
		}
	}
	if g.chance(8) {
		c.Filesystem.ReadOnlyRoot = boolp(g.chance(2))
	}
	if g.chance(8) {
		c.Syscalls.Profile = g.pick(ProfileDefault, ProfileCompat, ProfileOff, ProfileOff)
	}
	c.Process.EnvPass = g.subset(7, "CI", "NPM_TOKEN", "HOME", "LANG")
	return c
}

func (g generator) capabilities() Capabilities {
	caps := enforcingAll()
	for _, id := range Controls {
		if g.r.IntN(12) == 0 {
			caps.Controls[id] = Control{Reason: "not enforced in this draw"}
		}
	}
	if g.chance(2) {
		caps.MinCPUMillis, caps.MinMemoryBytes, caps.MinPIDs = 10, 6<<20, 2
	}
	return caps
}

// atMost reports whether the limit in force is at or under the ceiling's.
func atMost(limit *int64, top amount) bool {
	if top.unlimited {
		return true
	}
	return limit != nil && *limit <= top.n
}

// checkUnderCeiling holds a policy in force to the ceiling, field by field,
// except the limits that were not applied.
func checkUnderCeiling(t *testing.T, n Normal, c Ceiling) {
	t.Helper()
	b, vs := c.read()
	if len(vs) != 0 {
		t.Fatalf("the ceiling is not valid: %s", vs)
	}
	dropped := map[string]bool{}
	for _, key := range n.DefaultsNotApplied {
		dropped[key] = true
	}
	for _, l := range []struct {
		key   string
		limit *int64
		top   amount
	}{
		{KeyLimitCPU, n.Limits.CPUMillis, b.limits.cpu},
		{KeyLimitMemory, n.Limits.MemoryBytes, b.limits.memory},
		{KeyLimitPIDs, n.Limits.PIDs, b.limits.pids},
		{KeyLimitWall, n.Limits.WallNanos, b.limits.wall},
	} {
		if dropped[l.key] {
			if l.limit != nil {
				t.Errorf("%s is listed as not applied and is %d", l.key, *l.limit)
			}
			continue
		}
		if !atMost(l.limit, l.top) {
			t.Errorf("%s in force is above the ceiling of %s: %s", l.key, l.top.text, canonical(t, n))
		}
		if l.limit != nil && *l.limit < 1 {
			t.Errorf("%s in force is %d: a limit that is set is at least 1", l.key, *l.limit)
		}
	}
	if n.Storage.Upper == UpperTmpfs {
		if !b.tmpfs || !atMost(n.Limits.DiskBytes, b.limits.disk) {
			t.Errorf("the tmpfs layer or its quota is above the ceiling: %s", canonical(t, n))
		}
	} else if n.Storage.Upper != UpperDisk || n.Limits.DiskBytes != nil {
		t.Errorf("storage in force: %s", canonical(t, n))
	}
	switch n.Network.Mode {
	case NetworkNone:
		if len(n.Network.Allow) != 0 {
			t.Errorf("a closed network with destinations: %s", canonical(t, n))
		}
	case NetworkProxy:
		if !b.proxy || len(n.Network.Allow) == 0 || len(Uncovered(n.Network.Allow, b.allow)) != 0 {
			t.Errorf("the network in force is above the ceiling: %s", canonical(t, n))
		}
	default:
		t.Errorf("network mode %q", n.Network.Mode)
	}
	if b.readOnlyRoot && !n.Filesystem.ReadOnlyRoot {
		t.Errorf("a writable root under a ceiling that requires a read-only one")
	}
	got, known := profileRank(n.Syscalls.Profile)
	if weakest, _ := profileRank(b.profile); !known || got > weakest {
		t.Errorf("profile %q under a ceiling of %q", n.Syscalls.Profile, b.profile)
	}
	for _, name := range n.Process.EnvPass {
		if !b.envPass[name] {
			t.Errorf("%s is passed and the ceiling does not list it", name)
		}
	}
}

// TestWithinImpliesPolicyInForceUnderCeiling is the property the ceiling
// rests on, on 10,000 pairs drawn with a fixed seed: when Within finds
// nothing, the policy in force is at or under the ceiling in every field,
// and is itself within the ceiling.
func TestWithinImpliesPolicyInForceUnderCeiling(t *testing.T) {
	g := generator{rand.New(rand.NewPCG(2026, 1125))}
	const pairs = 10_000
	within, ran := 0, 0
	for i := 0; i < pairs && !t.Failed(); i++ {
		p, c := g.policy(), g.ceiling()
		if len(c.Check()) != 0 {
			t.Fatalf("the generator drew a ceiling that is not valid: %+v\n%s", c, c.Check())
		}
		vs := Within(p, c)

		// With every control enforced, Resolve refuses exactly what Within
		// refuses.
		n, unapplied, rvs := Resolve(p, c, enforcingAll())
		if !reflect.DeepEqual(vs, rvs) {
			t.Fatalf("pair %d: Within says\n%s\nand Resolve says\n%s\npolicy %+v\nceiling %+v", i, lines(vs), lines(rvs), p, c)
		}
		if len(vs) == 0 {
			within++
			if len(unapplied) != 0 || len(n.DefaultsNotApplied) != 0 {
				t.Fatalf("pair %d: defaults were dropped on a backend that enforces everything: %v", i, unapplied)
			}
			checkUnderCeiling(t, n, c)
			if again := Within(policyOf(n), c); len(again) != 0 {
				t.Fatalf("pair %d: the policy in force is not within the ceiling:\n%s\n%s", i, again, canonical(t, n))
			}
			// Resolving what is in force changes nothing: a fixed point.
			if n2, _, vs2 := Resolve(policyOf(n), c, enforcingAll()); len(vs2) != 0 || canonical(t, n2) != canonical(t, n) {
				t.Fatalf("pair %d: resolving the policy in force gives\n %s\nfrom\n %s\n%s", i, canonical(t, n2), canonical(t, n), lines(vs2))
			}
		}

		// With a backend that lacks some controls, what is accepted keeps
		// the promises of Resolve.
		caps := g.capabilities()
		n, unapplied, rvs = Resolve(p, c, caps)
		if len(rvs) != 0 {
			if !reflect.DeepEqual(n, Normal{}) || unapplied != nil {
				t.Fatalf("pair %d: a refused policy left %+v, %v behind", i, n, unapplied)
			}
			continue
		}
		ran++
		if len(vs) != 0 {
			t.Fatalf("pair %d: Resolve accepted what Within refuses:\n%s", i, vs)
		}
		checkUnderCeiling(t, n, c)
		for _, r := range n.Requires() {
			if !caps.Control(r.Control).Enforced {
				t.Fatalf("pair %d: the policy in force needs %s for %s, which is not enforced", i, r.Control, r.Key)
			}
		}
		if len(unapplied) != len(n.DefaultsNotApplied) {
			t.Fatalf("pair %d: %v and %v do not name the same keys", i, unapplied, n.DefaultsNotApplied)
		}
		for j, u := range unapplied {
			if u.Key != n.DefaultsNotApplied[j] || caps.Control(u.Control).Enforced || u.Reason == "" {
				t.Fatalf("pair %d: unapplied %+v beside %v", i, u, n.DefaultsNotApplied)
			}
		}
	}
	// The test means something only if both outcomes were drawn often.
	if within < pairs/5 || within > pairs*4/5 || ran < pairs/20 {
		t.Errorf("%d of %d pairs were within, %d ran on a partial backend: the generator no longer exercises the property", within, pairs, ran)
	}
	t.Logf("%d of %d pairs within the ceiling; %d accepted on a backend that lacks controls", within, pairs, ran)
}
