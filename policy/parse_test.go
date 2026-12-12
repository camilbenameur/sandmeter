package policy

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
)

// defaultV1 is the default policy as the first schema wrote it out.
const defaultV1 = `
[limits]
cpu = 1.0
memory = "512MiB"
pids = 256
wall = "60s"

[network]
mode = "none"
allow = []

[filesystem]
read_only_root = true

[syscalls]
filter = "default"
`

// defaultV2 is the same policy in schema v2.
const defaultV2 = `
version = 2

[limits]
cpu = 1
memory = "512MiB"
pids = 256
wall = "60s"

[storage]
upper = "disk"

[network]
mode = "none"

[filesystem]
read_only_root = true

[syscalls]
profile = "default"
`

// refusal parses a file that must be refused and returns the violations.
func refusal(t *testing.T, doc string) Violations {
	t.Helper()
	p, err := Parse([]byte(doc))
	if err == nil {
		t.Fatalf("the file was accepted as %+v:\n%s", p, doc)
	}
	var vs Violations
	if !errors.As(err, &vs) {
		t.Fatalf("the error is not a list of violations: %v", err)
	}
	if !reflect.DeepEqual(p, Policy{}) {
		t.Errorf("a refused file left a policy behind: %+v", p)
	}
	return vs
}

func TestParseReadsEveryV2Key(t *testing.T) {
	got, err := Parse([]byte(fullV2))
	if err != nil {
		t.Fatal(err)
	}
	var want Policy
	if err := decodeStrict(t, fullV2, &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Parse read\n %+v\nand the struct tags read\n %+v", got, want)
	}
}

func TestParseTellsUnsetFromEveryValue(t *testing.T) {
	p, err := Parse([]byte("version = 2\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p, Policy{Version: 2}) {
		t.Errorf("an empty v2 file reads as %+v", p)
	}
	// Empty lists and tables are keys that were left out.
	p, err = Parse([]byte("version = 2\n[network]\nallow = []\n[process]\nenv = {}\nenv_pass = []\nworkdir = \"\"\n[workspace]\nexclude = []\n[limits]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p, Policy{Version: 2}) {
		t.Errorf("empty lists read as %+v", p)
	}
	// An empty string is not a key that was left out: it is refused, so
	// that nothing a file wrote is read as "take the default".
	for key, line := range map[string]string{
		"limits.memory":    "[limits]\nmemory = \"\"",
		"limits.wall":      "[limits]\nwall = \"\"",
		"limits.disk":      "[limits]\ndisk = \"\"",
		"storage.upper":    "[storage]\nupper = \"\"",
		"network.mode":     "[network]\nmode = \"\"",
		"syscalls.profile": "[syscalls]\nprofile = \"\"",
	} {
		vs := refusal(t, "version = 2\n"+line+"\n")
		if len(vs) != 1 || vs[0].Key != key || !strings.Contains(vs[0].Reason, "empty") {
			t.Errorf("%s = \"\" is refused with %q", key, vs)
		}
	}
}

func TestParseVersions(t *testing.T) {
	for _, doc := range []string{"", "version = 1\n", "version = 2\n"} {
		p, err := Parse([]byte(doc))
		if err != nil || p.Version != Version2 {
			t.Errorf("%q: %+v, %v", doc, p, err)
		}
	}
	for _, doc := range []string{"version = 3\n", "version = 0\n", "version = -1\n", "version = \"2\"\n", "version = 2.0\n", "version = true\n"} {
		vs := refusal(t, doc)
		if len(vs) != 1 || vs[0].Key != "version" || !strings.Contains(vs[0].Reason, "it reads 2, and 1") {
			t.Errorf("%q is refused with %q", doc, vs)
		}
	}
}

// TestParseLimits goes through what each limit may hold. Whatever is
// refused is refused with the key named.
func TestParseLimits(t *testing.T) {
	type tc struct {
		value  string
		reason string // part of the reason; empty when the value is accepted
	}
	const zero = "is not a limit: a limit is a positive amount (write \"unlimited\""
	for key, cases := range map[string][]tc{
		"cpu": {
			{`nan`, "not a finite number"}, {`+nan`, "not a finite number"}, {`inf`, "not a finite number"}, {`+inf`, "not a finite number"}, {`-inf`, "not a finite number"},
			{`-1`, zero}, {`-0.5`, zero}, {`0`, zero}, {`0.0`, zero}, {`-0.0`, zero},
			{`0.0009`, "under 0.001"}, {`1e-300`, "under 0.001"},
			{`1024.5`, "above 1024 cores"}, {`1e300`, "above 1024 cores"}, {`4096`, "above 1024 cores"},
			{`"lots"`, "neither a number nor \"unlimited\""}, {`true`, "must be a number or \"unlimited\", not a boolean"}, {`[1]`, "not an array"},
			{`0.001`, ""}, {`0.5`, ""}, {`2`, ""}, {`1024`, ""}, {`"unlimited"`, ""},
		},
		"pids": {
			{`nan`, "not a finite number"}, {`inf`, "not a finite number"}, {`-inf`, "not a finite number"},
			{`-1`, zero}, {`0`, zero}, {`1.5`, "not a whole number"}, {`0.5`, "not a whole number"},
			{`4194305`, "above 4194304"}, {`1e300`, "above 4194304"}, {`9223372036854775807`, "above 4194304"},
			{`"UNLIMITED"`, "neither a number nor"},
			{`1`, ""}, {`256`, ""}, {`256.0`, ""}, {`4194304`, ""}, {`"unlimited"`, ""},
		},
		"memory": {
			{`nan`, "must be a size in quotes"}, {`inf`, "must be a size in quotes"}, {`1.5`, "must be a size in quotes"},
			{`-1`, "is not a size"}, {`"-1MiB"`, "not a whole number followed by"}, {`0`, zero}, {`"0"`, zero}, {`"0MiB"`, zero},
			{`"1MiB"`, "under 4MiB"}, {`4194303`, "under 4MiB"}, {`"2PiB"`, "not a whole number followed by"}, {`"2000000TiB"`, "above 1PiB"},
			{`"9999999999999999999TiB"`, "too large"}, {`"1.5GiB"`, "not a whole number followed by"}, {`"lots"`, "\"unlimited\" is the other value accepted"},
			{`"4MiB"`, ""}, {`"512MiB"`, ""}, {`"512mb"`, ""}, {`536870912`, ""}, {`"1TiB"`, ""}, {`"1024TiB"`, ""}, {`"unlimited"`, ""},
		},
		"wall": {
			{`60`, "must be a string, not an integer"}, {`nan`, "must be a string"}, {`"60"`, "not a number with a unit"},
			{`"-60s"`, "not a number with a unit"}, {`"0s"`, zero}, {`"0"`, zero}, {`"169h"`, "above 168h0m0s"}, {`"9999999999h"`, "not a number with a unit"},
			{`"1ns"`, ""}, {`"60s"`, ""}, {`"1h30m"`, ""}, {`"168h"`, ""}, {`"unlimited"`, ""},
		},
		"disk": {
			{`nan`, "must be a size in quotes"}, {`-5`, "is not a size"}, {`0`, zero}, {`"0"`, zero},
			{`"512KiB"`, "under 1MiB"}, {`"2000000TiB"`, "above 1PiB"},
			{`"1MiB"`, ""}, {`"1GiB"`, ""}, {`1048576`, ""}, {`"unlimited"`, ""},
		},
	} {
		for _, c := range cases {
			doc := "version = 2\n[limits]\n" + key + " = " + c.value + "\n[storage]\nupper = \"tmpfs\"\n"
			p, err := Parse([]byte(doc))
			if c.reason == "" {
				if err != nil {
					t.Errorf("limits.%s = %s was refused: %v", key, c.value, err)
				}
				continue
			}
			if err == nil {
				t.Errorf("limits.%s = %s was accepted as %+v", key, c.value, p.Limits)
				continue
			}
			var vs Violations
			if !errors.As(err, &vs) || len(vs) != 1 || vs[0].Key != "limits."+key || !strings.Contains(vs[0].Reason, c.reason) {
				t.Errorf("limits.%s = %s is refused with %q; want one violation of the key that says %q", key, c.value, err, c.reason)
			}
		}
	}
}

// TestParseRefusesWhatABackendWouldRefuse: nothing gets past the parser
// that a later stage, the proxy or the kernel interface of a limit, would
// refuse after the sandbox was built.
func TestParseRefusesWhatABackendWouldRefuse(t *testing.T) {
	for _, tc := range []struct{ doc, key, reason string }{
		{"version = 2\n[limits]\ncpu = nan\n", "limits.cpu", "not a finite number"},
		{"version = 2\n[limits]\ncpu = 1e300\n", "limits.cpu", "above 1024 cores"},
		{"version = 2\n[limits]\ncpu = 0.000001\n", "limits.cpu", "under 0.001"},
		{"version = 2\n[network]\nmode = \"proxy\"\nallow = [\"[2001:db8::1]:443\"]\n", "network.allow[0]", "IPv6 addresses are not supported"},
		{"version = 2\n[network]\nmode = \"proxy\"\nallow = [\"example.com:+443\"]\n", "network.allow[0]", "the port must be a decimal number"},
		{"version = 2\n[network]\nmode = \"proxy\"\nallow = [\"exa\\tmple.com,x:443\"]\n", "network.allow[0]", "not a printable ASCII character"},
		{"version = 2\n[network]\nmode = \"proxy\"\nallow = [\"-x:1\"]\n", "network.allow[0]", "a label of the name"},
		// The same values in a file of the first schema.
		{"[limits]\ncpu = nan\n", "limits.cpu", "not a finite number"},
		{"[limits]\ncpu = inf\n", "limits.cpu", "not a finite number"},
		{"[limits]\ncpu = 1e300\n", "limits.cpu", "above 1024 cores"},
		{"[limits]\npids = -4\n", "limits.pids", "is not a limit"},
	} {
		vs := refusal(t, tc.doc)
		if len(vs) != 1 || vs[0].Key != tc.key || !strings.Contains(vs[0].Reason, tc.reason) {
			t.Errorf("%q is refused with %q; want %s: ...%s...", tc.doc, vs, tc.key, tc.reason)
		}
	}
}

func TestParseListsEveryUnknownKey(t *testing.T) {
	vs := refusal(t, "version = 2\ncolour = 1\n[limits]\ncpus = 2\nmemmory = \"1GiB\"\n[network]\nmode = \"none\"\nallows = []\n[syscalls]\nfilter = \"off\"\n[mounts]\nsrc = \"/\"\n[limits.extra]\na = 1\n")
	if len(vs) != 1 || vs[0].Key != "policy" {
		t.Fatalf("got %q", vs)
	}
	const want = "unknown keys: limits.cpus, limits.extra, limits.memmory, network.allows, syscalls.filter (the version 1 name of syscalls.profile), colour, mounts"
	if vs[0].Reason != want {
		t.Errorf("reason\n %s\nwant\n %s", vs[0].Reason, want)
	}

	// In a file of the first schema too, with a word about the keys that
	// only need the version line.
	vs = refusal(t, "[limits]\ncpu = 1\ndisk = \"1GiB\"\nmem = 1\n[storage]\nupper = \"tmpfs\"\n[syscalls]\nprofile = \"compat\"\n[process]\nworkdir = \"/\"\n")
	if len(vs) != 1 || vs[0].Key != "policy" {
		t.Fatalf("got %q", vs)
	}
	for _, want := range []string{
		"limits.disk (a key of version 2: add version = 2 to the file)", "limits.mem,", "storage (a key of version 2", "process (a key of version 2",
		"syscalls.profile (the version 2 name of syscalls.filter",
	} {
		if !strings.Contains(vs[0].Reason, want) {
			t.Errorf("reason %q lacks %q", vs[0].Reason, want)
		}
	}

	// One unknown key, and a name that is not a bare key is shown quoted.
	vs = refusal(t, "version = 2\n\"a b\\n\" = 1\n")
	if len(vs) != 1 || vs[0].Reason != `unknown key: "a b\n"` {
		t.Errorf("got %q", vs)
	}

	// A long list is cut, and says by how much.
	var doc strings.Builder
	doc.WriteString("version = 2\n")
	for i := range 50 {
		doc.WriteString("k" + string(rune('a'+i/26)) + string(rune('a'+i%26)) + " = 1\n")
	}
	vs = refusal(t, doc.String())
	if len(vs) != 1 || !strings.HasSuffix(vs[0].Reason, ", and 30 more") {
		t.Errorf("got %q", vs)
	}
}

func TestParseReportsEveryFaultAtOnce(t *testing.T) {
	vs := refusal(t, `
version = 2
typo = true
[limits]
cpu = 0
memory = true
pids = 1.5
wall = "soon"
[storage]
upper = "ssd"
[network]
mode = "proxy"
allow = ["ok.example.com", 7, "bad host"]
[filesystem]
read_only_root = "yes"
[syscalls]
profile = "strict"
[process]
env = { "A=B" = "1", OK = 2, FINE = "x" }
env_pass = ["FINE", "9X"]
workdir = "relative/"
[workspace]
exclude = ["", "ok"]
`)
	want := []string{
		"policy", "limits.cpu", "limits.memory", "limits.pids", "limits.wall", "storage.upper",
		"network.allow[1]", "filesystem.read_only_root", "syscalls.profile",
		"process.env", "process.env", "process.env_pass[0]", "process.env_pass[1]", "process.workdir", "workspace.exclude[0]",
	}
	// allow[1] is reported for its type, and nothing more is said about a
	// list that could not be read whole: neither that "bad host" is no
	// destination, nor that the list is empty.
	if got := vs.Keys(); !reflect.DeepEqual(got, want) {
		t.Errorf("keys\n %q\nwant\n %q\n%v", got, want, vs)
	}
}

func TestParseTypeFaultsNameTheKey(t *testing.T) {
	for doc, want := range map[string]string{
		"version = 2\nlimits = 5\n":                                         "limits: must be a table, not an integer",
		"version = 2\n[[limits]]\ncpu = 1\n":                                "limits: must be a table, not an array",
		"version = 2\n[network]\nallow = \"example.com\"\n":                 "network.allow: must be an array of strings, not a string",
		"version = 2\n[filesystem]\nread_only_root = 1\n":                   "filesystem.read_only_root: must be true or false, not an integer",
		"version = 2\n[process]\nenv = [\"A=1\"]\n":                         "process.env: must be a table of strings, not an array",
		"version = 2\n[process]\nworkdir = 1979-05-27\n":                    "process.workdir: must be a string, not a date or a time",
		"version = 2\n[limits]\nmemory = { soft = \"1GiB\" }\n":             "limits.memory: must be a size in quotes such as \"512MiB\", or a whole number of bytes, not a table",
		"[filesystem]\nread_only_root = \"true\"\n":                         "filesystem.read_only_root: must be true or false, not a string",
		"[syscalls]\nfilter = \"strict\"\n":                                 "syscalls.filter: \"strict\" is not \"default\" or \"off\"",
		"[network]\nmode = \"bridge\"\n":                                    "network.mode: \"bridge\" is not \"none\", the one network mode of version 1 that is left (version 2 adds \"proxy\")",
		"version = 2\n[network]\nmode = \"allowlist\"\n":                    "network.mode: \"allowlist\" is not \"none\" or \"proxy\"",
		"version = 2\n[network]\nallow = [\"example.com\"]\n":               "network.allow: the list must be empty unless network.mode is \"proxy\"",
		"version = 2\n[network]\nmode = \"proxy\"\n":                        "network.allow: the list is empty: name at least one destination, or use network.mode = \"none\"",
		"version = 2\n[limits]\ndisk = \"1GiB\"\n":                          "limits.disk: a disk quota exists only with storage.upper = \"tmpfs\": set that key, or remove this one (without a quota, the free-space floor of the host still applies)",
		"version = 2\n[process]\nenv = { A = \"1\" }\nenv_pass = [\"A\"]\n": "process.env_pass[0]: A is also set in process.env: a variable is given a value there or passed from the client, not both",
	} {
		_, err := Parse([]byte(doc))
		if err == nil || err.Error() != want {
			t.Errorf("%q:\n got  %v\n want %s", doc, err, want)
		}
	}
}

func TestParseRefusesWhatIsNotTOML(t *testing.T) {
	for _, doc := range []string{"version = \n", "[limits\ncpu = 1\n", "a = 1\na = 2\n", "cpu = 99999999999999999999\n"} {
		_, err := Parse([]byte(doc))
		var vs Violations
		if err == nil || errors.As(err, &vs) || !strings.Contains(err.Error(), "not valid TOML") {
			t.Errorf("%q: %v", doc, err)
		}
		var perr toml.ParseError
		if !errors.As(err, &perr) {
			t.Errorf("%q: the decoder's error, which has the line, is lost: %v", doc, err)
		}
	}
	for _, doc := range []string{"\xff\xfe", "version = 2\n# \xc3\x28\n"} {
		if _, err := Parse([]byte(doc)); err == nil || !strings.Contains(err.Error(), "not UTF-8") {
			t.Errorf("%q: %v", doc, err)
		}
	}
	// A file longer than a policy can be is refused unread.
	long := append([]byte("version = 2\n#"), bytes.Repeat([]byte("x"), MaxFileBytes)...)
	if _, err := Parse(long); err == nil || !strings.Contains(err.Error(), "the most that is read") {
		t.Errorf("a long file: %v", err)
	}
}

// TestAllowlistIsRefusedWithOneLine pins the text a user of the first
// release reads when their file asks for the network mode that is gone.
func TestAllowlistIsRefusedWithOneLine(t *testing.T) {
	const want = `network.mode: "allowlist" was removed with the routed network: egress is now filtered by name through a proxy; write version = 2 and, under [network], mode = "proxy" and allow = ["name[:port]"]`
	for _, doc := range []string{
		"[network]\nmode = \"allowlist\"\nallow = [\"example.com:80\", \"example.com:443\"]\n",
		"version = 1\n[network]\nmode = \"allowlist\"\nallow = [\"192.0.2.7:22\", \"[2001:db8::1]:443\", \"not a destination\"]\n",
		"[network]\nmode = \"allowlist\"\n",
	} {
		_, err := Parse([]byte(doc))
		if err == nil || err.Error() != want {
			t.Errorf("%q:\n got  %v\n want %s", doc, err, want)
		}
		if err != nil && strings.Contains(err.Error(), "\n") {
			t.Errorf("the refusal has more than one line: %q", err)
		}
	}
}

func TestV1KeysMapOntoV2(t *testing.T) {
	writable := false
	for doc, want := range map[string]Policy{
		"": {Version: 2},
		defaultV1: func() Policy {
			p := Default()
			p.Storage = Storage{} // v1 has no such key: it stays unset
			return p
		}(),
		// Zero and the empty string meant "no limit".
		"[limits]\ncpu = 0\nmemory = \"\"\npids = 0\nwall = \"\"\n": {
			Version: 2,
			Limits:  Limits{CPU: NoLimit(), Memory: Unlimited, PIDs: NoLimit(), Wall: Unlimited},
		},
		"[limits]\ncpu = 0.0\n":                                 {Version: 2, Limits: Limits{CPU: NoLimit()}},
		"[limits]\ncpu = 2.5\npids = 64\n":                      {Version: 2, Limits: Limits{CPU: Num(2.5), PIDs: Num(64)}},
		"[syscalls]\nfilter = \"off\"\n":                        {Version: 2, Syscalls: Syscalls{Profile: ProfileOff}},
		"[filesystem]\nread_only_root=false\n":                  {Version: 2, Filesystem: Filesystem{ReadOnlyRoot: &writable}},
		"version = 1\n[network]\nmode = \"none\"\nallow = []\n": {Version: 2, Network: Network{Mode: NetworkNone}},
	} {
		got, err := Parse([]byte(doc))
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%q read as\n %+v, %v\nwant\n %+v", doc, got, err, want)
		}
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.toml")
	if err := os.WriteFile(path, []byte(defaultV2), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := Load(path)
	if err != nil || !reflect.DeepEqual(p, Default()) {
		t.Errorf("Load = %+v, %v; want the default policy", p, err)
	}

	if _, err := Load(filepath.Join(dir, "absent.toml")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing file: %v", err)
	}

	bad := filepath.Join(dir, "bad.toml")
	if err := os.WriteFile(bad, []byte("version = 2\n[limits]\ncpu = nan\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Load(bad)
	var vs Violations
	if !errors.As(err, &vs) || len(vs) != 1 || vs[0].Key != "limits.cpu" || !strings.Contains(err.Error(), "bad.toml") {
		t.Errorf("a refused file: %v", err)
	}

	// A file longer than a policy can be is not read to its end.
	long := filepath.Join(dir, "long.toml")
	if err := os.WriteFile(long, bytes.Repeat([]byte("# filler\n"), MaxFileBytes/8), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(long); err == nil || !strings.Contains(err.Error(), "the most that is read") {
		t.Errorf("a long file: %v", err)
	}
}
