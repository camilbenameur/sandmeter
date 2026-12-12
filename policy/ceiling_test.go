package policy

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// TestCeilingCanonicalBytesArePinned holds the canonical form of a ceiling
// in place. Its hash is recorded in receipts: if this test fails, the change
// under test altered what those hashes mean.
func TestCeilingCanonicalBytesArePinned(t *testing.T) {
	const want = `{"limits":{"cpu_millis":1000,"memory_bytes":536870912,"pids":256,"wall_ns":60000000000,"disk_bytes":536870912},"storage":{"upper":"tmpfs"},"network":{"mode":"none","allow":[]},"filesystem":{"read_only_root":false},"syscalls":{"profile":"compat"},"process":{"env_pass":[]}}`
	for name, c := range map[string]Ceiling{
		"the built-in ceiling":     BuiltinCeiling(),
		"an empty [ceiling] table": {},
		"other spellings": {
			Limits:  Limits{CPU: Num(1.0004), Memory: "512M", Wall: "1m", Disk: "536870912"},
			Network: Network{Mode: NetworkNone, Allow: []string{}},
			Process: CeilingProcess{EnvPass: []string{}},
		},
	} {
		got, err := c.Canonical()
		if err != nil || string(got) != want {
			t.Errorf("%s:\n %s, %v\nwant\n %s", name, got, err, want)
		}
		hash, err := c.Hash()
		if err != nil || hash != HashBytes([]byte(want)) {
			t.Errorf("%s: Hash = %s, %v", name, hash, err)
		}
	}

	wide := wideCeiling()
	wide.Network.Allow = []string{"B.example.org:80", "*.a.example.org", "b.example.org:80", "192.0.2.7:8443/raw"}
	wide.Process.EnvPass = []string{"NPM_TOKEN", "CI", "NPM_TOKEN"}
	const wantWide = `{"limits":{"cpu_millis":null,"memory_bytes":null,"pids":null,"wall_ns":null,"disk_bytes":null},"storage":{"upper":"tmpfs"},"network":{"mode":"proxy","allow":["*.a.example.org:443","192.0.2.7:8443/raw","b.example.org:80"]},"filesystem":{"read_only_root":false},"syscalls":{"profile":"off"},"process":{"env_pass":["CI","NPM_TOKEN"]}}`
	if got, err := wide.Canonical(); err != nil || string(got) != wantWide {
		t.Errorf("a wide ceiling:\n %s, %v\nwant\n %s", got, err, wantWide)
	}

	// One bound changed is another hash.
	base, _ := BuiltinCeiling().Hash()
	for name, change := range map[string]func(*Ceiling){
		"a limit":   func(c *Ceiling) { c.Limits.PIDs = Num(257) },
		"the word":  func(c *Ceiling) { c.Limits.Wall = Unlimited },
		"a profile": func(c *Ceiling) { c.Syscalls.Profile = ProfileOff },
		"a root":    func(c *Ceiling) { c.Filesystem.ReadOnlyRoot = boolp(true) },
		"a name":    func(c *Ceiling) { c.Process.EnvPass = []string{"CI"} },
		"a network": func(c *Ceiling) { c.Network = Network{Mode: NetworkProxy, Allow: []string{"example.org"}} },
	} {
		c := BuiltinCeiling()
		change(&c)
		if got, err := c.Hash(); err != nil || got == base {
			t.Errorf("%s changed and the hash is %s, %v", name, got, err)
		}
	}
}

func TestCeilingCheck(t *testing.T) {
	for name, c := range map[string]Ceiling{
		"empty":    {},
		"built-in": BuiltinCeiling(),
		"wide":     wideCeiling(),
		// A quota is a bound a ceiling may hold whatever its storage.
		"a quota beside disk storage": {Limits: Limits{Disk: "1GiB"}, Storage: Storage{Upper: UpperDisk}},
	} {
		if vs := c.Check(); len(vs) != 0 {
			t.Errorf("%s ceiling is refused:\n%s", name, vs)
		}
	}
	for _, tc := range []struct {
		name string
		c    Ceiling
		want string
	}{
		{"zero", Ceiling{Limits: Limits{CPU: Num(0)}}, "ceiling.limits.cpu: 0 is not a limit: a limit is a positive amount (write \"unlimited\" for no limit, or leave the key out)"},
		{"negative", Ceiling{Limits: Limits{PIDs: Num(-1)}}, "ceiling.limits.pids: -1 is not a limit"},
		{"above the range", Ceiling{Limits: Limits{CPU: Num(1e300)}}, "ceiling.limits.cpu: 1e+300 is above 1024 cores"},
		{"under the range", Ceiling{Limits: Limits{Memory: "1MiB"}}, `ceiling.limits.memory: "1MiB" is under 4MiB`},
		{"not a size", Ceiling{Limits: Limits{Disk: "big"}}, `ceiling.limits.disk: size "big" is not a whole number`},
		{"not a duration", Ceiling{Limits: Limits{Wall: "60"}}, `ceiling.limits.wall: duration "60" is not a number with a unit`},
		{"storage", Ceiling{Storage: Storage{Upper: "ssd"}}, `ceiling.storage.upper: "ssd" is not "disk" or "tmpfs"`},
		{"mode", Ceiling{Network: Network{Mode: "allowlist"}}, `ceiling.network.mode: "allowlist" is not "none" or "proxy"`},
		{"profile", Ceiling{Syscalls: Syscalls{Profile: "unconfined"}}, `ceiling.syscalls.profile: "unconfined" is not`},
		{"a destination", Ceiling{Network: Network{Mode: NetworkProxy, Allow: []string{"example.org", "*:443"}}}, `ceiling.network.allow[1]: "*:443": invalid destination`},
		{"any host", Ceiling{Network: Network{Mode: NetworkProxy, Allow: []string{"*"}}}, `ceiling.network.allow[0]: "*": invalid destination`},
		{"a list without the mode", Ceiling{Network: Network{Allow: []string{"example.org"}}}, `ceiling.network.allow: the list grants nothing while mode is "none": set mode = "proxy", or empty the list`},
		{"the mode without a list", Ceiling{Network: Network{Mode: NetworkProxy}}, `ceiling.network.allow: the list is empty, so mode = "proxy" grants nothing`},
		{"a name", Ceiling{Process: CeilingProcess{EnvPass: []string{"OK", "NPM_*"}}}, `ceiling.process.env_pass[1]: "NPM_*" is not a variable name`},
	} {
		vs := tc.c.Check()
		if len(vs) != 1 || !strings.HasPrefix(vs[0].Error(), tc.want) {
			t.Errorf("%s:\n%s\nwant\n%s", tc.name, lines(vs), tc.want)
		}
		if _, err := tc.c.Hash(); err == nil {
			t.Errorf("%s: a ceiling that is not valid has a hash", tc.name)
		}
		if _, err := tc.c.Canonical(); !errors.As(err, new(Violations)) {
			t.Errorf("%s: Canonical says %v", tc.name, err)
		}
	}
}

func TestCeilingFilled(t *testing.T) {
	if got := (Ceiling{}).Filled(); !reflect.DeepEqual(got, BuiltinCeiling()) {
		t.Errorf("an empty ceiling fills to %+v", got)
	}
	wide := wideCeiling()
	if got := wide.Filled(); !reflect.DeepEqual(got, wide) {
		t.Errorf("a ceiling with every key changes when filled: %+v", got)
	}
	// One key set, the others built in. The requirement of a read-only
	// root is a value, not an absence.
	got := Ceiling{Limits: Limits{Memory: "4GiB"}, Filesystem: Filesystem{ReadOnlyRoot: boolp(true)}}.Filled()
	want := BuiltinCeiling()
	want.Limits.Memory = "4GiB"
	want.Filesystem.ReadOnlyRoot = boolp(true)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("filled\n %+v\nwant\n %+v", got, want)
	}
}

const operatorFile = `
version = 1

[paths]
home = "/var/lib/sandmeter"

[budgets]
sessions = "many"   # not this function's business

[ceiling.limits]
cpu = 4
memory = 8589934592
pids = "unlimited"
wall = "1h"
disk = "2GiB"

[ceiling.storage]
upper = "tmpfs"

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

func TestParseCeiling(t *testing.T) {
	c, err := ParseCeiling([]byte(operatorFile))
	if err != nil {
		t.Fatal(err)
	}
	want := Ceiling{
		Limits:     Limits{CPU: Num(4), Memory: "8589934592", PIDs: NoLimit(), Wall: "1h", Disk: "2GiB"},
		Storage:    Storage{Upper: UpperTmpfs},
		Network:    Network{Mode: NetworkProxy, Allow: []string{"pypi.org", "*.pythonhosted.org:443"}},
		Filesystem: Filesystem{ReadOnlyRoot: boolp(true)},
		Syscalls:   Syscalls{Profile: ProfileOff},
		Process:    CeilingProcess{EnvPass: []string{"NPM_TOKEN"}},
	}
	if !reflect.DeepEqual(c, want) {
		t.Errorf("read\n %+v\nwant\n %+v", c, want)
	}

	// No table, or an empty one, is the built-in ceiling once filled.
	for _, doc := range []string{"", "version = 1\n", "[ceiling]\n", "[ceiling.limits]\n[ceiling.network]\nallow = []\n"} {
		c, err := ParseCeiling([]byte(doc))
		if err != nil || !reflect.DeepEqual(c, Ceiling{}) || !reflect.DeepEqual(c.Filled(), BuiltinCeiling()) {
			t.Errorf("%q read as %+v, %v", doc, c, err)
		}
	}
}

func TestParseCeilingRefuses(t *testing.T) {
	for doc, want := range map[string]string{
		"ceiling = 5\n":                              "ceiling: must be a table, not an integer",
		"[ceiling.limits]\ncpu = nan\n":              "ceiling.limits.cpu: nan is not a finite number",
		"[ceiling.limits]\ncpu = inf\n":              "ceiling.limits.cpu: inf is not a finite number",
		"[ceiling.limits]\ncpu = 0\n":                "ceiling.limits.cpu: 0 is not a limit",
		"[ceiling.limits]\nmemory = \"\"\n":          "ceiling.limits.memory: the value is empty: write a size such as \"512MiB\", or \"unlimited\", or leave the key out",
		"[ceiling.limits]\nmemory = 0\n":             "ceiling.limits.memory: \"0\" is not a limit",
		"[ceiling.limits]\nwall = \"forever\"\n":     "ceiling.limits.wall: duration \"forever\" is not a number with a unit",
		"[ceiling.limits]\ncpus = 4\n":               "ceiling: unknown key: ceiling.limits.cpus",
		"[ceiling]\nlimit = 4\n[ceiling.mounts]\n":   "ceiling: unknown keys: ceiling.limit, ceiling.mounts",
		"[ceiling.process]\nenv = { A = \"1\" }\n":   "ceiling: unknown key: ceiling.process.env",
		"[ceiling.workspace]\nexclude = []\n":        "ceiling: unknown key: ceiling.workspace",
		"[ceiling.network]\nmode = \"proxy\"\n":      "ceiling.network.allow: the list is empty, so mode = \"proxy\" grants nothing",
		"[ceiling.network]\nallow = [\"a.b\", 1]\n":  "ceiling.network.allow[1]: must be a string, not an integer",
		"[ceiling.syscalls]\nprofile = \"\"\n":       "ceiling.syscalls.profile: the value is empty",
		"[ceiling.filesystem]\nread_only_root = 0\n": "ceiling.filesystem.read_only_root: must be true or false, not an integer",
		"[ceiling\n": "the file is not valid TOML",
	} {
		c, err := ParseCeiling([]byte(doc))
		if err == nil || !strings.HasPrefix(err.Error(), want) || strings.Contains(err.Error(), "\n") {
			t.Errorf("%q:\n got  %v\n want %s", doc, err, want)
		}
		if !reflect.DeepEqual(c, Ceiling{}) {
			t.Errorf("%q: a refused table left %+v behind", doc, c)
		}
	}
	// Every fault at once.
	_, err := ParseCeiling([]byte("[ceiling.limits]\ncpu = -1\npids = 0.5\ntypo = 1\n[ceiling.syscalls]\nprofile = \"none\"\n"))
	var vs Violations
	if !errors.As(err, &vs) || !reflect.DeepEqual(vs.Keys(), []string{"ceiling.limits.cpu", "ceiling.limits.pids", "ceiling.syscalls.profile", "ceiling"}) {
		t.Errorf("faults: %v", err)
	}
}
