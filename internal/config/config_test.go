package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/policy"
)

// packaged is the default operator file that the packages install. It is
// the contract of this parser: the keys it holds are the keys of the
// operator file, and the values it writes are the built-in ones.
const packaged = "../../packaging/config.toml"

func TestPackagedFileIsTheBuiltinConfiguration(t *testing.T) {
	data, err := os.ReadFile(packaged)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(data)
	if err != nil {
		t.Fatalf("the default operator file is refused:\n%v", err)
	}
	if want := Builtin(); !reflect.DeepEqual(c, want) {
		t.Errorf("the default operator file reads as\n %+v\nand the built-in configuration is\n %+v", c, want)
	}
}

func TestNoTextIsTheBuiltinConfiguration(t *testing.T) {
	for _, doc := range []string{"", "version = 1\n", "# nothing\n", "[ceiling]\n[paths]\n[budgets]\n"} {
		c, err := Parse([]byte(doc))
		if err != nil || !reflect.DeepEqual(c, Builtin()) {
			t.Errorf("%q reads as %+v, %v", doc, c, err)
		}
	}
}

func TestBuiltin(t *testing.T) {
	c := Builtin()
	if c.File != "" {
		t.Errorf("the built-in configuration names a file: %q", c.File)
	}
	if c.Home.Dir != layout.DefaultHome || c.Home.StateDir != layout.DefaultHome+"/state" {
		t.Errorf("home %+v", c.Home)
	}
	// The sandbox ids stay clear of the subordinate ranges that
	// distributions hand to the first users, which start at 100000.
	if layout.DefaultIDBase != 1879048192 || c.IDBase != layout.DefaultIDBase {
		t.Errorf("id base %d, layout's default %d", c.IDBase, layout.DefaultIDBase)
	}
	if !reflect.DeepEqual(c.Backends, []string{policy.BackendNative}) || c.DefaultBackend() != policy.BackendNative {
		t.Errorf("backends %v: the native backend alone is enabled without a file", c.Backends)
	}
	if !c.BackendEnabled(policy.BackendNative) || c.BackendEnabled(policy.BackendGVisor) || c.BackendEnabled("") {
		t.Error("BackendEnabled does not follow the list")
	}
	if c.Images.Default != layout.DefaultImage || len(c.Images.Allow) != 0 || c.Images.Pull {
		t.Errorf("images %+v: the default image only, and no pull by a member", c.Images)
	}
	if err := checkPinned(c.Images.Default); err != nil {
		t.Errorf("the default image %q %v", c.Images.Default, err)
	}
	b := c.Budgets
	if b.Sessions < 1 || b.Commands < 1 || b.Connections < 1 || b.WorkspaceBytes < 1 || b.WorkspaceEntries < 1 || b.ReceiptBytes < 1 {
		t.Errorf("budgets %+v: every budget is finite and positive", b)
	}
	if c.Floor.MinFreeBytes < 1 || c.Floor.MinFreeInodes < 1 {
		t.Errorf("floor %+v: the guard is on", c.Floor)
	}
	if len(c.DenyExtra) != 0 {
		t.Errorf("deny_extra %v", c.DenyExtra)
	}
	// The ceiling: the default limits, no network, no passed variable, no
	// profile weaker than compat.
	if !reflect.DeepEqual(c.Ceiling, policy.BuiltinCeiling()) {
		t.Errorf("ceiling %+v", c.Ceiling)
	}
	if hash, err := policy.BuiltinCeiling().Hash(); err != nil || hash != c.CeilingSHA256 || len(hash) != 64 {
		t.Errorf("ceiling hash %q, want %q, %v", c.CeilingSHA256, hash, err)
	}
	if vs := policy.Within(policy.Default(), c.Ceiling); len(vs) != 0 {
		t.Errorf("the default policy is refused under the built-in configuration:\n%s", vs)
	}
}

// everyKey sets every key of the operator file to a value that is not the
// built-in one.
const everyKey = `
version = 1

[paths]
home = "/srv/sandmeter"
state = "/mnt/fast/sandmeter-state"

[ids]
base = 2000000000

[backends]
enabled = ["gvisor", "native"]

[backends.gvisor]
runsc = "/opt/gvisor/runsc"
platform = "kvm"

[images]
default = "registry.example.org/base/build@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
allow = ["docker.io/library/*", "ghcr.io/example/build:*"]
pull = true

[budgets]
sessions = 2
commands = 1
connections = 3
workspace_bytes = "100MiB"
workspace_entries = 5000
receipt_bytes = 1048576

[floor]
min_free_bytes = "10GiB"
min_free_inodes = 50000

[network]
deny_extra = ["168.63.129.16/32", "10.20.30.40/16", "fd00::1/8"]

[ceiling.limits]
cpu = 8
memory = "16GiB"
pids = "unlimited"
wall = "2h"
disk = "4GiB"

[ceiling.storage]
upper = "disk"

[ceiling.network]
mode = "proxy"
allow = ["pypi.org", "*.pythonhosted.org:443"]

[ceiling.filesystem]
read_only_root = true

[ceiling.syscalls]
profile = "off"

[ceiling.process]
env_pass = ["NPM_TOKEN"]
`

func TestParseReadsEveryKey(t *testing.T) {
	c, err := Parse([]byte(everyKey))
	if err != nil {
		t.Fatal(err)
	}
	readOnly := true
	want := Config{
		Home:     layout.Home{Dir: "/srv/sandmeter", StateDir: "/mnt/fast/sandmeter-state"},
		IDBase:   2000000000,
		Backends: []string{policy.BackendGVisor, policy.BackendNative},
		GVisor:   GVisor{Runsc: "/opt/gvisor/runsc", Platform: "kvm"},
		Images: Images{
			Default: "registry.example.org/base/build@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			Allow:   []string{"docker.io/library/*", "ghcr.io/example/build:*"},
			Pull:    true,
		},
		Budgets: Budgets{Sessions: 2, Commands: 1, Connections: 3, WorkspaceBytes: 100 << 20, WorkspaceEntries: 5000, ReceiptBytes: 1 << 20},
		Floor:   Floor{MinFreeBytes: 10 << 30, MinFreeInodes: 50000},
		// A prefix is kept in its masked form.
		DenyExtra: []netip.Prefix{netip.MustParsePrefix("168.63.129.16/32"), netip.MustParsePrefix("10.20.0.0/16"), netip.MustParsePrefix("fd00::/8")},
		Ceiling: policy.Ceiling{
			Limits:     policy.Limits{CPU: policy.Num(8), Memory: "16GiB", PIDs: policy.NoLimit(), Wall: "2h", Disk: "4GiB"},
			Storage:    policy.Storage{Upper: policy.UpperDisk},
			Network:    policy.Network{Mode: policy.NetworkProxy, Allow: []string{"pypi.org", "*.pythonhosted.org:443"}},
			Filesystem: policy.Filesystem{ReadOnlyRoot: &readOnly},
			Syscalls:   policy.Syscalls{Profile: policy.ProfileOff},
			Process:    policy.CeilingProcess{EnvPass: []string{"NPM_TOKEN"}},
		},
	}
	want.CeilingSHA256, err = want.Ceiling.Hash()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c, want) {
		t.Errorf("read\n %+v\nwant\n %+v", c, want)
	}
	if c.CeilingSHA256 == Builtin().CeilingSHA256 {
		t.Error("another ceiling has the hash of the built-in one")
	}
	if c.DefaultBackend() != policy.BackendGVisor {
		t.Errorf("the default backend is %q, not the first one listed", c.DefaultBackend())
	}

	// No value of the file above is the built-in one: every key was read.
	b := Builtin()
	cv, bv := reflect.ValueOf(c), reflect.ValueOf(b)
	for i := 0; i < cv.NumField(); i++ {
		if name := cv.Type().Field(i).Name; name != "File" && reflect.DeepEqual(cv.Field(i).Interface(), bv.Field(i).Interface()) {
			t.Errorf("field %s kept its built-in value", name)
		}
	}
}

// TestPartialCeilingIsFilledIn: a key the [ceiling] table leaves out is the
// built-in bound, never no bound.
func TestPartialCeilingIsFilledIn(t *testing.T) {
	c, err := Parse([]byte("[ceiling.limits]\nmemory = \"4GiB\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := policy.BuiltinCeiling()
	want.Limits.Memory = "4GiB"
	if !reflect.DeepEqual(c.Ceiling, want) {
		t.Errorf("ceiling\n %+v\nwant\n %+v", c.Ceiling, want)
	}
	p := policy.Policy{Limits: policy.Limits{Memory: "4GiB", PIDs: policy.Num(257)}}
	if got := policy.Within(p, c.Ceiling).Keys(); !reflect.DeepEqual(got, []string{"limits.pids"}) {
		t.Errorf("a policy above the built-in task limit violates %v", got)
	}
}

// The lowest and the highest base are accepted, and the ids taken from
// the highest end at the largest id a process can have.
func TestParseIDBaseBounds(t *testing.T) {
	highest := layout.MaxID - (layout.ReservedIDs - 1)
	for _, base := range []uint32{layout.IDCount, 2000000000, highest} {
		c, err := Parse([]byte(fmt.Sprintf("[ids]\nbase = %d\n", base)))
		if err != nil {
			t.Errorf("base %d refused: %v", base, err)
			continue
		}
		if c.IDBase != base {
			t.Errorf("base %d read as %d", base, c.IDBase)
		}
		if _, egress, err := layout.ServiceIDs(c.IDBase); err != nil || egress > layout.MaxID {
			t.Errorf("base %d: service ids %d, %v", base, egress, err)
		}
	}
	for _, base := range []uint32{highest + 1, highest + 2, 1<<32 - 1, layout.IDCount - 1} {
		if _, err := Parse([]byte(fmt.Sprintf("[ids]\nbase = %d\n", base))); err == nil || !strings.Contains(err.Error(), "ids.base") {
			t.Errorf("base %d: %v", base, err)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	for _, tc := range []struct{ doc, where, detail string }{
		{"version = 2\n", "version", "2 is not a version of the operator file this build reads: it reads 1"},
		{"version = \"1\"\n", "version", "a string is not a version"},

		{"[paths]\nhome = \"var/lib/sandmeter\"\n", "paths.home", `"var/lib/sandmeter": the path must be absolute`},
		{"[paths]\nhome = \"/var/lib/sandmeter/\"\n", "paths.home", "the path must be clean"},
		{"[paths]\nhome = \"/var/lib/sand:meter\"\n", "paths.home", "must not contain a colon or a comma"},
		{"[paths]\nhome = \"/var/lib/sand,meter\"\n", "paths.home", "must not contain a colon or a comma"},
		{"[paths]\nhome = \"/\"\n", "paths.home", "must not be the root directory"},
		{"[paths]\nhome = 7\n", "paths.home", "must be a string, not an integer"},
		{"[paths]\nhome = \"/run/sandmeter\"\n", "paths.home", "which is a memory filesystem"},
		{"[paths]\nstate = \"/run/sandmeter/state\"\n", "paths.state", "which is a memory filesystem"},
		{"[paths]\nstate = \"/dev/shm/sandmeter\"\n", "paths.state", "which is a memory filesystem"},
		{"[paths]\nstate = \"state\"\n", "paths.state", `"state": the path must be absolute`},
		{"[paths]\nstate = \"/mnt/a:b\"\n", "paths.state", "must not contain a colon or a comma"},
		{"[paths]\nstate = \"/var/lib/sandmeter\"\n", "paths.state", "give the state a directory of its own"},
		{"[paths]\nstate = \"/var/lib/sandmeter/keys\"\n", "paths.state", "give the state a directory of its own"},
		{"[paths]\nstate = \"/var/lib/sandmeter/images/x\"\n", "paths.state", "give the state a directory of its own"},
		{"[paths]\nstate = \"/var\"\n", "paths.state", "give the state a directory of its own"},

		{"[ids]\nbase = 4294901758\n", "ids.base", "id base 4294901758: the 65538 ids taken from a base"},
		{"[ids]\nbase = 4294901758\n", "ids.base", "the base is 4294901757 at most"},
		{"[ids]\nbase = 4294967295\n", "ids.base", "the base is 4294901757 at most"},
		{"[ids]\nbase = 4294967296\n", "ids.base", "is not between 0 and 4294967295"},
		{"[ids]\nbase = 9223372036854775807\n", "ids.base", "is not between 0 and 4294967295"},
		{"[ids]\nbase = 65535\n", "ids.base", "id base 65535: ids of a sandbox would be ids of the host's own accounts"},
		{"[ids]\nbase = 0\n", "ids.base", "ids of a sandbox would be ids of the host's own accounts"},
		{"[ids]\nbase = -1\n", "ids.base", "is not between 0 and 4294967295"},
		{"[ids]\nbase = 1e9\n", "ids.base", "must be a whole number, not a float"},
		{"[ids]\nbase = \"1879048192\"\n", "ids.base", "must be a whole number, not a string"},

		{"[backends]\nenabled = []\n", "backends.enabled", "the list is empty, so no session could start"},
		{"[backends]\nenabled = [\"native\", \"docker\"]\n", "backends.enabled[1]", `"docker" is not a backend`},
		{"[backends]\nenabled = [\"native\", \"native\"]\n", "backends.enabled[1]", "listed twice"},
		{"[backends]\nenabled = \"native\"\n", "backends.enabled", "must be an array of strings, not a string"},
		{"[backends]\nenabled = [1]\n", "backends.enabled[0]", "must be a string, not an integer"},
		{"[backends.gvisor]\nrunsc = \"runsc\"\n", "backends.gvisor.runsc", "PATH is never searched"},
		{"[backends.gvisor]\nrunsc = \"/usr/bin/../bin/runsc\"\n", "backends.gvisor.runsc", "not an absolute path in its shortest form"},
		{"[backends.gvisor]\nplatform = \"gvisor --debug\"\n", "backends.gvisor.platform", "is not one of systrap, kvm, ptrace"},

		{"[images]\ndefault = \"docker.io/library/alpine:3.24\"\n", "images.default", "is not pinned by digest"},
		{"[images]\ndefault = \"alpine@sha256:abc\"\n", "images.default", "is not pinned by digest"},
		{"[images]\ndefault = \"@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n", "images.default", "is not an image reference"},
		{"[images]\ndefault = \"al pine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n", "images.default", "is not an image reference"},
		{"[images]\ndefault = \"alpine@sha256:0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef\"\n", "images.default", "is not pinned by digest"},
		{"[images]\nallow = [\"docker.io/library/*\", \"\"]\n", "images.allow[1]", "is not a pattern over image references"},
		{"[images]\nallow = [\"docker.io/lib rary/*\"]\n", "images.allow[0]", "is not a pattern over image references"},
		{"[images]\npull = \"yes\"\n", "images.pull", "must be true or false, not a string"},

		{"[budgets]\nsessions = 0\n", "budgets.sessions", "0 is not a positive number: there is no value that switches this bound off"},
		{"[budgets]\ncommands = -1\n", "budgets.commands", "-1 is not a positive number"},
		{"[budgets]\nconnections = 9999999\n", "budgets.connections", "is above 1048576"},
		{"[budgets]\nsessions = \"unlimited\"\n", "budgets.sessions", "must be a whole number, not a string"},
		{"[budgets]\nworkspace_bytes = \"0\"\n", "budgets.workspace_bytes", "0 bytes is not a positive size"},
		{"[budgets]\nworkspace_bytes = \"2 gigs\"\n", "budgets.workspace_bytes", `size "2 gigs" is not a whole number followed by an optional unit`},
		{"[budgets]\nworkspace_bytes = 1.5\n", "budgets.workspace_bytes", "must be a size in quotes"},
		{"[budgets]\nworkspace_entries = 0\n", "budgets.workspace_entries", "is not a positive number"},
		{"[budgets]\nreceipt_bytes = -5\n", "budgets.receipt_bytes", "-5 bytes is not a positive size"},
		{"[floor]\nmin_free_bytes = \"0MiB\"\n", "floor.min_free_bytes", "is not a positive size"},
		{"[floor]\nmin_free_inodes = 0\n", "floor.min_free_inodes", "is not a positive number"},

		{"[network]\ndeny_extra = [\"168.63.129.16\"]\n", "network.deny_extra[0]", `"168.63.129.16" is not an address prefix`},
		{"[network]\ndeny_extra = [\"10.0.0.0/8\", \"metadata.internal/32\"]\n", "network.deny_extra[1]", "is not an address prefix"},
		{"[network]\ndeny_extra = [\"10.0.0.0/33\"]\n", "network.deny_extra[0]", "is not an address prefix"},
		{"[network]\ndeny_extra = [\"::ffff:10.0.0.0/64\"]\n", "network.deny_extra[0]", "IPv4-mapped IPv6 prefix shorter than 96 bits"},

		{"[ceiling.limits]\ncpu = nan\n", "ceiling.limits.cpu", "is not a finite number"},
		{"[ceiling.limits]\nmemory = 0\n", "ceiling.limits.memory", "is not a limit"},
		{"[ceiling.limits]\npids = 1e300\n", "ceiling.limits.pids", "is above 4194304"},
		{"[ceiling.network]\nmode = \"proxy\"\nallow = [\"*\"]\n", "ceiling.network.allow[0]", "invalid destination"},
		{"[ceiling.network]\nallow = [\"pypi.org\"]\n", "ceiling.network.allow", "the list grants nothing while mode is \"none\""},
		{"[ceiling.process]\nenv_pass = [\"*\"]\n", "ceiling.process.env_pass[0]", "is not a variable name"},
		{"[ceiling.limits]\ncpus = 4\n", "ceiling", "unknown key: ceiling.limits.cpus"},

		{"colour = \"blue\"\n", "operator file", "unknown key: colour (a key that is not known is refused"},
		{"[budgets]\nsession = 4\n[daemon]\nmax = 1\n[backends.gvisor]\nmin_release = \"x\"\n", "operator file", "unknown keys: backends.gvisor.min_release, budgets.session, daemon"},
		{"[profiles.offline]\nversion = 2\n", "operator file", "unknown key: profiles"},
		{"[paths\n", "operator file", "it is not valid TOML"},
		{"\xff\xfe", "operator file", "it is not UTF-8 text"},
	} {
		c, err := Parse([]byte(tc.doc))
		var problems Problems
		isList := errors.As(err, &problems)
		if !isList || len(problems) != 1 || problems[0].Where != tc.where || !strings.Contains(problems[0].Detail, tc.detail) {
			t.Errorf("%q is refused with %v\nwant one problem, %s: ...%s...", tc.doc, err, tc.where, tc.detail)
		}
		if !reflect.DeepEqual(c, Config{}) {
			t.Errorf("%q: a refused file left a configuration behind: %+v", tc.doc, c)
		}
	}

	long := append([]byte("# "), make([]byte, policy.MaxFileBytes)...)
	for i := 2; i < len(long); i++ {
		long[i] = 'x'
	}
	if _, err := Parse(long); err == nil || !strings.Contains(err.Error(), "the most that is read") {
		t.Errorf("a long file: %v", err)
	}
}

// TestParseRefusesLongKeys: the decoder costs memory quadratic in the number
// of parts of a dotted key or of a table name, so a document with a key of
// too many parts is refused before it is decoded, and without much memory.
func TestParseRefusesLongKeys(t *testing.T) {
	dotted := strings.Repeat("a.", 1999) + "a"
	for name, doc := range map[string]string{
		"a dotted key":       dotted + " = 1\n",
		"a header":           "[" + dotted + "]\n",
		"an array of tables": "[[" + dotted + "]]\n",
		"an inline table":    "[budgets]\nx = {" + dotted + " = 1}\n",
		"the longest key":    strings.Repeat("a.", (policy.MaxFileBytes-8)/2) + "a = 1\n",
	} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		_, err := Parse([]byte(doc))
		runtime.ReadMemStats(&after)
		if err == nil || !strings.Contains(err.Error(), "parts") {
			t.Errorf("%s: %v, want a refusal for the parts of a key", name, err)
		}
		if used := after.TotalAlloc - before.TotalAlloc; used > 4<<20 {
			t.Errorf("%s: %d bytes allocated", name, used)
		}
	}
}

// TestParseRefusesDeepNesting: the decoder costs memory quadratic in the
// depth of a document, so one that nests too deep is refused before it is
// decoded, and without much memory.
func TestParseRefusesDeepNesting(t *testing.T) {
	for name, doc := range map[string]string{
		"arrays":        "x = " + strings.Repeat("[", policy.MaxFileBytes-8),
		"inline tables": "[budgets]\nx = " + strings.Repeat("{a=", (policy.MaxFileBytes-32)/3),
	} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		_, err := Parse([]byte(doc))
		runtime.ReadMemStats(&after)
		if err == nil || !strings.Contains(err.Error(), "levels deep") {
			t.Errorf("%s: %v, want a refusal for the depth", name, err)
		}
		if used := after.TotalAlloc - before.TotalAlloc; used > 16<<20 {
			t.Errorf("%s: %d bytes allocated", name, used)
		}
	}
}

func TestParseReportsEveryProblem(t *testing.T) {
	_, err := Parse([]byte(`
typo = 1
[paths]
home = "relative"
[ids]
base = 100
[backends]
enabled = ["podman"]
[images]
default = "alpine:latest"
[budgets]
sessions = 0
workspace_bytes = "lots"
[floor]
min_free_inodes = -1
[network]
deny_extra = ["everything"]
[ceiling.limits]
cpu = 0
wall = "never"
[ceiling.syscalls]
profile = "none"
`))
	var problems Problems
	_ = errors.As(err, &problems)
	var where []string
	for _, p := range problems {
		where = append(where, p.Where)
	}
	want := []string{
		"paths.home", "ids.base", "backends.enabled[0]", "images.default", "budgets.sessions", "budgets.workspace_bytes",
		"floor.min_free_inodes", "network.deny_extra[0]", "ceiling.limits.cpu", "ceiling.limits.wall", "ceiling.syscalls.profile", "operator file",
	}
	if !reflect.DeepEqual(where, want) {
		t.Errorf("problems at\n %q\nwant\n %q\n%v", where, want, err)
	}
	if got := strings.Count(err.Error(), "\n") + 1; got != len(want) {
		t.Errorf("%d lines for %d problems:\n%v", got, len(want), err)
	}
}

func TestProblems(t *testing.T) {
	var none Problems
	if none.Err() != nil {
		t.Error("an empty list is an error")
	}
	ps := Problems{{Where: "ids.base", Detail: "too high"}, {Where: "/etc/sandmeter", Detail: "writable"}}
	if err := ps.Err(); err == nil || err.Error() != "ids.base: too high\n/etc/sandmeter: writable" {
		t.Errorf("message %q", err)
	}
}

// TestDenyExtraMappedPrefixIsStoredAsIPv4: a netip prefix never matches an
// address of the other family, so a mapped prefix would deny nothing.
func TestDenyExtraMappedPrefixIsStoredAsIPv4(t *testing.T) {
	c, err := Parse([]byte("[network]\ndeny_extra = [\"::ffff:10.1.2.3/104\", \"::ffff:168.63.129.16/128\", \"fd00::/8\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("168.63.129.16/32"), netip.MustParsePrefix("fd00::/8")}
	if !reflect.DeepEqual(c.DenyExtra, want) {
		t.Fatalf("deny_extra %v, want %v", c.DenyExtra, want)
	}
	for _, addr := range []string{"10.200.0.1", "168.63.129.16"} {
		if !c.DenyExtra[0].Contains(netip.MustParseAddr(addr)) && !c.DenyExtra[1].Contains(netip.MustParseAddr(addr)) {
			t.Errorf("%s is not denied", addr)
		}
	}
}
