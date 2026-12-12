package policy

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func boolp(b bool) *bool { return &b }

// wideCeiling grants everything a policy can ask for except what the test
// that uses it narrows.
func wideCeiling() Ceiling {
	return Ceiling{
		Limits:     Limits{CPU: NoLimit(), Memory: Unlimited, PIDs: NoLimit(), Wall: Unlimited, Disk: Unlimited},
		Storage:    Storage{Upper: UpperTmpfs},
		Network:    Network{Mode: NetworkProxy, Allow: []string{"*.example.org", "example.org", "*.example.org:80", "192.0.2.7:8443"}},
		Filesystem: Filesystem{ReadOnlyRoot: boolp(false)},
		Syscalls:   Syscalls{Profile: ProfileOff},
		Process:    CeilingProcess{EnvPass: []string{"NPM_TOKEN", "CI"}},
	}
}

func lines(vs Violations) string {
	if len(vs) == 0 {
		return "(nothing)"
	}
	return vs.Error()
}

// TestWeakenedPolicyIsRefusedLineByLine is the policy an agent could write
// for itself when nothing bounded it: no filter, a way out, no limit. Under
// the ceiling in force without an operator file, each of those is one line.
func TestWeakenedPolicyIsRefusedLineByLine(t *testing.T) {
	p, err := Parse([]byte(`
version = 2
[limits]
cpu = "unlimited"
memory = "unlimited"
pids = "unlimited"
wall = "unlimited"
[network]
mode = "proxy"
allow = ["169.254.169.254:80", "*.example.com"]
[filesystem]
read_only_root = false
[syscalls]
profile = "off"
[process]
env_pass = ["GITHUB_TOKEN"]
`))
	if err != nil {
		t.Fatal(err)
	}
	const want = `limits.cpu: "unlimited" is above the ceiling of 1
limits.memory: "unlimited" is above the ceiling of "512MiB"
limits.pids: "unlimited" is above the ceiling of 256
limits.wall: "unlimited" is above the ceiling of "60s"
network.mode: the ceiling grants no network: only "none" is allowed here
syscalls.profile: "off" is weaker than "compat", the weakest profile the ceiling grants
process.env_pass[0]: GITHUB_TOKEN is not among the variables the ceiling lets a policy pass from the client's environment`
	for name, c := range map[string]Ceiling{"the built-in ceiling": BuiltinCeiling(), "an empty [ceiling] table": {}} {
		if got := Within(p, c).Error(); got != want {
			t.Errorf("%s:\n%s\nwant\n%s", name, got, want)
		}
		// Resolve refuses it for the same reasons, whatever the host can do.
		n, unapplied, vs := Resolve(p, c, enforcingAll())
		if vs.Error() != want || unapplied != nil || !reflect.DeepEqual(n, Normal{}) {
			t.Errorf("%s: Resolve = %+v, %v,\n%s", name, n, unapplied, lines(vs))
		}
	}

	// The same file in the first schema, where zero and the empty string
	// were how one wrote "no limit".
	v1, err := Parse([]byte("[limits]\ncpu = 0\nmemory = \"\"\npids = 0\nwall = \"\"\n[filesystem]\nread_only_root = false\n[syscalls]\nfilter = \"off\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(Within(v1, BuiltinCeiling()).Keys(), " "), "limits.cpu limits.memory limits.pids limits.wall syscalls.profile"; got != want {
		t.Errorf("the v1 file violates %q, want %q", got, want)
	}
}

func TestWithinAcceptsWhatTheCeilingGrants(t *testing.T) {
	for name, p := range map[string]Policy{
		"the zero policy":    {},
		"nothing set":        {Version: 2},
		"the default":        Default(),
		"smaller limits":     {Limits: Limits{CPU: Num(0.5), Memory: "64MiB", PIDs: Num(16), Wall: "5s"}},
		"the ceiling itself": {Limits: Limits{CPU: Num(1), Memory: "512MiB", PIDs: Num(256), Wall: "60s", Disk: "512MiB"}, Storage: Storage{Upper: UpperTmpfs}},
		"other spellings":    {Limits: Limits{Memory: "536870912", Wall: "1m", Disk: "512M"}, Storage: Storage{Upper: UpperTmpfs}},
		"a writable root":    {Filesystem: Filesystem{ReadOnlyRoot: boolp(false)}},
		"the compat profile": {Syscalls: Syscalls{Profile: ProfileCompat}},
		"literal variables":  {Process: Process{Env: map[string]string{"CI": "1", "EMPTY": ""}, Workdir: "/workspace/sub"}, Workspace: Workspace{Exclude: []string{".env", "*.pem"}}},
	} {
		if vs := Within(p, BuiltinCeiling()); len(vs) != 0 {
			t.Errorf("%s is refused under the built-in ceiling:\n%s", name, vs)
		}
	}
	full, err := Parse([]byte(fullV2))
	if err != nil {
		t.Fatal(err)
	}
	c := wideCeiling()
	c.Network.Allow = []string{"pypi.org", "*.pythonhosted.org"}
	if vs := Within(full, c); len(vs) != 0 {
		t.Errorf("a policy with every key is refused under a ceiling that grants it:\n%s", vs)
	}
}

// TestWithinPerField narrows one field of a wide ceiling at a time.
func TestWithinPerField(t *testing.T) {
	for _, tc := range []struct {
		name    string
		policy  Policy
		ceiling func(*Ceiling)
		want    string // the violations, one per line; empty when accepted
	}{
		// Limits: at most the ceiling, and the word only under the word.
		{"cpu at the ceiling", Policy{Limits: Limits{CPU: Num(2)}}, func(c *Ceiling) { c.Limits.CPU = Num(2) }, ""},
		{"cpu above", Policy{Limits: Limits{CPU: Num(2.001)}}, func(c *Ceiling) { c.Limits.CPU = Num(2) }, "limits.cpu: 2.001 is above the ceiling of 2"},
		{"cpu within the same thousandth", Policy{Limits: Limits{CPU: Num(2.0004)}}, func(c *Ceiling) { c.Limits.CPU = Num(2) }, ""},
		{"cpu unlimited under a number", Policy{Limits: Limits{CPU: NoLimit()}}, func(c *Ceiling) { c.Limits.CPU = Num(64) }, `limits.cpu: "unlimited" is above the ceiling of 64`},
		{"cpu unlimited under unlimited", Policy{Limits: Limits{CPU: NoLimit()}}, func(c *Ceiling) {}, ""},
		{"memory above, in another unit", Policy{Limits: Limits{Memory: "1025MiB"}}, func(c *Ceiling) { c.Limits.Memory = "1GiB" }, `limits.memory: "1025MiB" is above the ceiling of "1GiB"`},
		{"memory equal, in another unit", Policy{Limits: Limits{Memory: "1024M"}}, func(c *Ceiling) { c.Limits.Memory = "1GiB" }, ""},
		{"memory unlimited", Policy{Limits: Limits{Memory: Unlimited}}, func(c *Ceiling) { c.Limits.Memory = "1GiB" }, `limits.memory: "unlimited" is above the ceiling of "1GiB"`},
		{"pids above", Policy{Limits: Limits{PIDs: Num(1025)}}, func(c *Ceiling) { c.Limits.PIDs = Num(1024) }, "limits.pids: 1025 is above the ceiling of 1024"},
		{"wall above", Policy{Limits: Limits{Wall: "61m"}}, func(c *Ceiling) { c.Limits.Wall = "1h" }, `limits.wall: "61m" is above the ceiling of "1h"`},
		{"wall equal", Policy{Limits: Limits{Wall: "3600s"}}, func(c *Ceiling) { c.Limits.Wall = "1h" }, ""},
		{"disk above", Policy{Limits: Limits{Disk: "2GiB"}, Storage: Storage{Upper: UpperTmpfs}}, func(c *Ceiling) { c.Limits.Disk = "1GiB" }, `limits.disk: "2GiB" is above the ceiling of "1GiB"`},
		{"a key left out of the ceiling is the built-in bound, not none", Policy{Limits: Limits{PIDs: Num(257)}}, func(c *Ceiling) { c.Limits.PIDs = Number{} }, "limits.pids: 257 is above the ceiling of 256"},

		// Storage.
		{"tmpfs under disk", Policy{Storage: Storage{Upper: UpperTmpfs}}, func(c *Ceiling) { c.Storage.Upper = UpperDisk }, `storage.upper: the ceiling grants "disk" only: a writable layer in memory is not allowed here`},
		{"disk under tmpfs", Policy{Storage: Storage{Upper: UpperDisk}}, func(c *Ceiling) {}, ""},
		{"a quota without the tmpfs layer", Policy{Limits: Limits{Disk: "1GiB"}}, func(c *Ceiling) {}, `limits.disk: a disk quota exists only with storage.upper = "tmpfs": set that key, or remove this one (without a quota, the free-space floor of the host still applies)`},

		// Network: none < proxy, and the list as a whole.
		{"proxy under none", Policy{Network: Network{Mode: NetworkProxy, Allow: []string{"a.example.org", "b.example.org"}}}, func(c *Ceiling) { c.Network = Network{Mode: NetworkNone} }, `network.mode: the ceiling grants no network: only "none" is allowed here`},
		{"none under proxy", Policy{Network: Network{Mode: NetworkNone}}, func(c *Ceiling) {}, ""},
		{"a name under a wildcard", Policy{Network: Network{Mode: NetworkProxy, Allow: []string{"api.example.org", "deep.er.example.org:443"}}}, func(c *Ceiling) {}, ""},
		{"a wildcard under a wildcard", Policy{Network: Network{Mode: NetworkProxy, Allow: []string{"*.sub.example.org", "*.example.org"}}}, func(c *Ceiling) {}, ""},
		{"a wider wildcard", Policy{Network: Network{Mode: NetworkProxy, Allow: []string{"*.example.org"}}}, func(c *Ceiling) { c.Network.Allow = []string{"*.api.example.org"} }, `network.allow[0]: "*.example.org" is not within the ceiling's allow list: the ceiling admits no such destination, or admits it only with a TLS check that this entry drops`},
		{"the apex is not under its wildcard", Policy{Network: Network{Mode: NetworkProxy, Allow: []string{"example.org"}}}, func(c *Ceiling) { c.Network.Allow = []string{"*.example.org"} }, `network.allow[0]: "example.org" is not within`},
		{"another port", Policy{Network: Network{Mode: NetworkProxy, Allow: []string{"api.example.org:8443", "api.example.org:80"}}}, func(c *Ceiling) {}, `network.allow[0]: "api.example.org:8443" is not within`},
		{"a port set", Policy{Network: Network{Mode: NetworkProxy, Allow: []string{"api.example.org:80", "api.example.org:443"}}}, func(c *Ceiling) {}, ""},
		{"an address the ceiling names", Policy{Network: Network{Mode: NetworkProxy, Allow: []string{"192.0.2.7:8443"}}}, func(c *Ceiling) {}, ""},
		{"a pattern never covers an address", Policy{Network: Network{Mode: NetworkProxy, Allow: []string{"192.0.2.8", "192.0.2.7"}}}, func(c *Ceiling) { c.Network.Allow = []string{"*.0.2.7.example.org", "*.example.org", "192.0.2.7:8443"} }, `network.allow[0]: "192.0.2.8" is not within` + "\x00" + `network.allow[1]: "192.0.2.7" is not within`},
		{"a TLS check dropped", Policy{Network: Network{Mode: NetworkProxy, Allow: []string{"api.example.org:443/raw"}}}, func(c *Ceiling) {}, `network.allow[0]: "api.example.org:443/raw" is not within`},
		{"a TLS check added", Policy{Network: Network{Mode: NetworkProxy, Allow: []string{"api.example.org:80/tls"}}}, func(c *Ceiling) {}, ""},
		{"spellings of one name", Policy{Network: Network{Mode: NetworkProxy, Allow: []string{"API.Example.ORG.", "api.example.org:443"}}}, func(c *Ceiling) { c.Network.Allow = []string{"api.example.org"} }, ""},
		{"each entry outside is listed", Policy{Network: Network{Mode: NetworkProxy, Allow: []string{"a.example.com", "ok.example.org", "b.example.com"}}}, func(c *Ceiling) {}, `network.allow[0]: "a.example.com" is not within` + "\x00" + `network.allow[2]: "b.example.com" is not within`},

		// Root filesystem.
		{"a writable root refused", Policy{Filesystem: Filesystem{ReadOnlyRoot: boolp(false)}}, func(c *Ceiling) { c.Filesystem.ReadOnlyRoot = boolp(true) }, "filesystem.read_only_root: the ceiling requires a read-only root filesystem"},
		{"a read-only root under a ceiling that grants a writable one", Policy{Filesystem: Filesystem{ReadOnlyRoot: boolp(true)}}, func(c *Ceiling) {}, ""},

		// Profiles: default < compat < off.
		{"off under compat", Policy{Syscalls: Syscalls{Profile: ProfileOff}}, func(c *Ceiling) { c.Syscalls.Profile = ProfileCompat }, `syscalls.profile: "off" is weaker than "compat", the weakest profile the ceiling grants`},
		{"compat under default", Policy{Syscalls: Syscalls{Profile: ProfileCompat}}, func(c *Ceiling) { c.Syscalls.Profile = ProfileDefault }, `syscalls.profile: "compat" is weaker than "default"`},
		{"off under default", Policy{Syscalls: Syscalls{Profile: ProfileOff}}, func(c *Ceiling) { c.Syscalls.Profile = ProfileDefault }, `syscalls.profile: "off" is weaker than "default"`},
		{"default under default", Policy{Syscalls: Syscalls{Profile: ProfileDefault}}, func(c *Ceiling) { c.Syscalls.Profile = ProfileDefault }, ""},
		{"compat under off", Policy{Syscalls: Syscalls{Profile: ProfileCompat}}, func(c *Ceiling) {}, ""},

		// Passed variables: exact names.
		{"a listed name", Policy{Process: Process{EnvPass: []string{"NPM_TOKEN"}}}, func(c *Ceiling) {}, ""},
		{"a name that is not listed", Policy{Process: Process{EnvPass: []string{"NPM_TOKEN", "AWS_SECRET_ACCESS_KEY"}}}, func(c *Ceiling) {}, "process.env_pass[1]: AWS_SECRET_ACCESS_KEY is not among the variables the ceiling lets a policy pass"},
		{"no pattern, no folding", Policy{Process: Process{EnvPass: []string{"npm_token", "NPM_TOKEN_2"}}}, func(c *Ceiling) {}, "process.env_pass[0]: npm_token is not among" + "\x00" + "process.env_pass[1]: NPM_TOKEN_2 is not among"},
		{"literal variables are not bounded", Policy{Process: Process{Env: map[string]string{"AWS_SECRET_ACCESS_KEY": "x"}}}, func(c *Ceiling) { c.Process.EnvPass = nil }, ""},

		// Values that are malformed whatever the ceiling.
		{"an unknown version", Policy{Version: 3}, func(c *Ceiling) {}, "version: 3 is not the version of this schema, which is 2"},
		{"a zero limit", Policy{Limits: Limits{CPU: Num(0), PIDs: Num(0), Memory: "0", Wall: "0s"}}, func(c *Ceiling) {}, "limits.cpu: 0 is not a limit" + "\x00" + `limits.memory: "0" is not a limit` + "\x00" + "limits.pids: 0 is not a limit" + "\x00" + `limits.wall: "0s" is not a limit`},
		{"a negative limit", Policy{Limits: Limits{CPU: Num(-1), PIDs: Num(-1)}}, func(c *Ceiling) {}, "limits.cpu: -1 is not a limit" + "\x00" + "limits.pids: -1 is not a limit"},
		{"a limit that would round to none", Policy{Limits: Limits{CPU: Num(0.0004)}}, func(c *Ceiling) {}, "limits.cpu: 0.0004 is under 0.001"},
		{"a bad mode, profile and storage", Policy{Storage: Storage{Upper: "ssd"}, Network: Network{Mode: "bridge"}, Syscalls: Syscalls{Profile: "unconfined"}}, func(c *Ceiling) {}, `storage.upper: "ssd" is not "disk" or "tmpfs"` + "\x00" + `network.mode: "bridge" is not "none" or "proxy"` + "\x00" + `syscalls.profile: "unconfined" is not "default" or "compat" or "off"`},
		{"a destination that is none", Policy{Network: Network{Mode: NetworkProxy, Allow: []string{"ok.example.org", "[::1]:443", "*"}}}, func(c *Ceiling) {}, `network.allow[1]: "[::1]:443": invalid destination: IPv6 addresses are not supported` + "\x00" + `network.allow[2]: "*": invalid destination`},
		{"a bad variable", Policy{Process: Process{Env: map[string]string{"A B": "1", "OK": "a\x00b"}, EnvPass: []string{"1X"}}}, func(c *Ceiling) {}, `process.env: the name "A B" is not a variable name` + "\x00" + "process.env: the value of OK is not UTF-8 text without a NUL byte" + "\x00" + `process.env_pass[0]: "1X" is not a variable name`},
		{"a relative working directory", Policy{Process: Process{Workdir: "src"}}, func(c *Ceiling) {}, `process.workdir: "src" is not an absolute path in its shortest form`},
		{"a working directory with dots", Policy{Process: Process{Workdir: "/workspace/../etc"}}, func(c *Ceiling) {}, `process.workdir: "/workspace/../etc" is not an absolute path in its shortest form`},
		{"an empty pattern", Policy{Workspace: Workspace{Exclude: []string{"ok", "", "a\xffb"}}}, func(c *Ceiling) {}, "workspace.exclude[1]: the pattern is empty" + "\x00" + "workspace.exclude[2]: the pattern is not UTF-8 text"},
	} {
		c := wideCeiling()
		tc.ceiling(&c)
		vs := Within(tc.policy, c)
		var want []string
		if tc.want != "" {
			want = strings.Split(tc.want, "\x00")
		}
		ok := len(vs) == len(want)
		for i := 0; ok && i < len(vs); i++ {
			ok = strings.HasPrefix(vs[i].Error(), want[i])
		}
		if !ok {
			t.Errorf("%s:\n%s\nwant\n%s", tc.name, lines(vs), strings.Join(want, "\n"))
		}
	}
}

// TestWithinUnderABrokenCeilingRefusesEverything: a ceiling that cannot be
// read bounds nothing, so it must not grant anything either.
func TestWithinUnderABrokenCeilingRefusesEverything(t *testing.T) {
	for name, c := range map[string]Ceiling{
		"a zero limit":        {Limits: Limits{PIDs: Num(0)}},
		"a size that is none": {Limits: Limits{Memory: "lots"}},
		"an unknown mode":     {Network: Network{Mode: "bridge"}},
		"an unknown profile":  {Syscalls: Syscalls{Profile: "unconfined"}},
		"a bad destination":   {Network: Network{Mode: NetworkProxy, Allow: []string{"*"}}},
	} {
		for _, p := range []Policy{{}, Default()} {
			vs := Within(p, c)
			if len(vs) == 0 || !strings.HasPrefix(vs[0].Key, "ceiling.") || !strings.Contains(vs[0].Reason, "no policy is accepted under it") {
				t.Errorf("%s: Within = %s", name, lines(vs))
			}
			if n, _, vs := Resolve(p, c, enforcingAll()); len(vs) == 0 || !reflect.DeepEqual(n, Normal{}) {
				t.Errorf("%s: Resolve accepted the policy as %+v", name, n)
			}
		}
	}
}

func TestViolationsFollowTheSchema(t *testing.T) {
	p := Policy{
		Version:    7,
		Limits:     Limits{CPU: NoLimit(), Memory: Unlimited, PIDs: NoLimit(), Wall: Unlimited, Disk: Unlimited},
		Storage:    Storage{Upper: UpperTmpfs},
		Network:    Network{Mode: NetworkProxy, Allow: []string{"a.example.com", "nope nope", "b.example.com"}},
		Filesystem: Filesystem{ReadOnlyRoot: boolp(false)},
		Syscalls:   Syscalls{Profile: ProfileOff},
		Process:    Process{Env: map[string]string{"": "x"}, EnvPass: []string{"A", "B"}, Workdir: "x"},
		Workspace:  Workspace{Exclude: []string{""}},
	}
	c := Ceiling{
		Limits:     Limits{Disk: "1GiB"},
		Storage:    Storage{Upper: UpperDisk},
		Network:    Network{Mode: NetworkProxy, Allow: []string{"example.org"}},
		Filesystem: Filesystem{ReadOnlyRoot: boolp(true)},
		Syscalls:   Syscalls{Profile: ProfileDefault},
	}
	want := []string{
		"version", "limits.cpu", "limits.memory", "limits.pids", "limits.wall", "limits.disk", "storage.upper",
		"network.allow[0]", "network.allow[1]", "network.allow[2]", "filesystem.read_only_root", "syscalls.profile",
		"process.env", "process.env_pass[0]", "process.env_pass[1]", "process.workdir", "workspace.exclude[0]",
	}
	if got := Within(p, c).Keys(); !reflect.DeepEqual(got, want) {
		t.Errorf("keys\n %q\nwant\n %q", got, want)
	}
}

// TestViolationsAreCappedPerKey: a hostile policy must not get a reply many
// times longer than itself. Each list lists its first violations, counts the
// rest in one line, and still refuses.
func TestViolationsAreCappedPerKey(t *testing.T) {
	const entries = 5000
	var allow, names []string
	for i := 0; i < entries; i++ {
		allow = append(allow, "bad name "+strings.Repeat("x", 20))
		names = append(names, "not a name")
	}
	p := Policy{
		Version: Version2,
		Network: Network{Mode: NetworkProxy, Allow: allow},
		Process: Process{EnvPass: names},
		Limits:  Limits{CPU: Num(-1)},
	}
	var fromParse Violations
	doc := "version = 2\n[network]\nmode = \"proxy\"\nallow = [\"" + strings.Join(allow, "\", \"") + "\"]\n"
	if _, err := Parse([]byte(doc)); !errors.As(err, &fromParse) {
		t.Fatalf("Parse: %v, want Violations", err)
	}
	for name, vs := range map[string]Violations{
		"Parse":   fromParse,
		"Within":  Within(p, wideCeiling()),
		"Resolve": mustViolations(t, p),
	} {
		counts := map[string]int{}
		for _, v := range vs {
			counts[strings.SplitN(v.Key, "[", 2)[0]]++
		}
		for key, n := range counts {
			if n > mostPerKey+1 {
				t.Errorf("%s: %d lines for %s", name, n, key)
			}
		}
		if len(vs) == 0 || len(vs.Error()) > 8<<10 {
			t.Errorf("%s: %d violations, %d bytes of text", name, len(vs), len(vs.Error()))
		}
	}
	// What is counted is the whole number of faults.
	var summary string
	for _, v := range fromParse {
		if strings.Contains(v.Reason, "more like these") {
			summary = v.Reason
		}
	}
	if !strings.Contains(summary, "and 4980 more like these (5000 in all)") {
		t.Errorf("summary %q", summary)
	}
}

func mustViolations(t *testing.T, p Policy) Violations {
	t.Helper()
	_, _, vs := Resolve(p, wideCeiling(), enforcingAll())
	return vs
}

// TestCeilingViolationsFollowTheSchema: the faults of a ceiling are in the
// order of the schema too, and not grouped by the index of a list.
func TestCeilingViolationsFollowTheSchema(t *testing.T) {
	_, err := ParseCeiling([]byte(`
[ceiling.process]
env_pass = ["a b"]
[ceiling.syscalls]
profile = "loose"
[ceiling.network]
mode = "proxy"
allow = ["ok.example.com", "bad name", "also bad"]
[ceiling.limits]
cpu = nan
`))
	var vs Violations
	if !errors.As(err, &vs) {
		t.Fatalf("error %v, want Violations", err)
	}
	want := []string{
		"ceiling.limits.cpu", "ceiling.network.allow[1]", "ceiling.network.allow[2]",
		"ceiling.syscalls.profile", "ceiling.process.env_pass[0]",
	}
	if got := vs.Keys(); !reflect.DeepEqual(got, want) {
		t.Errorf("keys\n %q\nwant\n %q", got, want)
	}
}
