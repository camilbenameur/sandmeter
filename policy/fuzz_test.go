package policy

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/BurntSushi/toml"
)

// grantingAll returns a ceiling that grants whatever p asks for: the checks
// a fuzz target makes after it are about the policy alone.
func grantingAll(p Policy) Ceiling {
	c := Ceiling{
		Limits:     Limits{CPU: NoLimit(), Memory: Unlimited, PIDs: NoLimit(), Wall: Unlimited, Disk: Unlimited},
		Storage:    Storage{Upper: UpperTmpfs},
		Filesystem: Filesystem{ReadOnlyRoot: boolp(false)},
		Syscalls:   Syscalls{Profile: ProfileOff},
		Process:    CeilingProcess{EnvPass: p.Process.EnvPass},
	}
	if p.Network.Mode == NetworkProxy {
		c.Network = Network{Mode: NetworkProxy, Allow: p.Network.Allow}
	}
	return c
}

// FuzzParsePolicy: no input makes Parse panic, and what it accepts is a
// policy that can be written out and read back as the same policy, and
// whose form in force is a fixed point.
func FuzzParsePolicy(f *testing.F) {
	for _, seed := range []string{
		"", "version = 2\n", "version = 1\n", "version = 3\n", fullV2, defaultV1, defaultV2,
		"[limits]\ncpu = nan\n", "[limits]\ncpu = 0\nmemory = \"\"\npids = 0\nwall = \"\"\n",
		"version = 2\n[limits]\ncpu = 1e300\nmemory = 536870912\npids = \"unlimited\"\nwall = \"1h30m\"\n",
		"[network]\nmode = \"allowlist\"\nallow = [\"example.com:80\"]\n",
		"version = 2\n[network]\nmode = \"proxy\"\nallow = [\"[2001:db8::1]:443\", \"*.example.org:80/raw\", 7]\n",
		"version = 2\n[process]\nenv = { A = \"\\u0000\", \"B C\" = 1 }\nenv_pass = [\"A\"]\nworkdir = \"/a/../b\"\n",
		"version = 2\n[storage]\nupper = \"tmpfs\"\n[limits]\ndisk = \"1GiB\"\n[workspace]\nexclude = [\"\", \"*.pem\"]\n",
		"version = 2\nlimits = 1\n[[network]]\n", "a = 1979-05-27T07:32:00Z\n", "version = 2\n[limits\n", "\xff\xfe",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := Parse(data)
		if err != nil {
			if !reflect.DeepEqual(p, Policy{}) {
				t.Fatalf("a refused file left a policy behind: %+v", p)
			}
			return
		}

		// What Parse accepts is well formed: under a ceiling that grants
		// everything, nothing is left to refuse.
		c := grantingAll(p)
		if vs := Within(p, c); len(vs) != 0 {
			t.Fatalf("Parse accepted what Within refuses under a ceiling that grants everything:\n%s", vs)
		}
		n, unapplied, vs := Resolve(p, c, enforcingAll())
		if len(vs) != 0 || len(unapplied) != 0 {
			t.Fatalf("Resolve: %v\n%s", unapplied, vs)
		}

		// Written out and read back, it is the same policy.
		var buf bytes.Buffer
		if err := toml.NewEncoder(&buf).Encode(p); err != nil {
			t.Fatalf("the policy does not encode: %v", err)
		}
		back, err := Parse(buf.Bytes())
		if err != nil || !reflect.DeepEqual(back, p) {
			t.Fatalf("wrote\n%s\nand read back\n %+v, %v\nwant\n %+v", buf.String(), back, err, p)
		}

		// The canonical bytes read back as the same policy in force, and
		// resolving that policy again changes nothing.
		first, err := n.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		var decoded Normal
		dec := json.NewDecoder(bytes.NewReader(first))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&decoded); err != nil {
			t.Fatalf("the canonical bytes do not decode: %v\n%s", err, first)
		}
		again, err := decoded.Canonical()
		if err != nil || !bytes.Equal(first, again) {
			t.Fatalf("decoded and encoded again:\n %s\nfrom\n %s", again, first)
		}
		n2, _, vs := Resolve(policyOf(n), c, enforcingAll())
		if len(vs) != 0 {
			t.Fatalf("the policy in force is refused when resolved again:\n%s\n%s", vs, first)
		}
		if second, _ := n2.Canonical(); !bytes.Equal(first, second) {
			t.Fatalf("resolved again:\n %s\nfrom\n %s", second, first)
		}
	})
}

// FuzzWithin: no policy and no ceiling make Within or Resolve panic, well
// formed or not; and whenever Within finds nothing, the policy in force is
// under the ceiling in every field and is itself within it.
func FuzzWithin(f *testing.F) {
	const wide = "[limits]\ncpu = \"unlimited\"\nmemory = \"unlimited\"\npids = 4096\nwall = \"1h\"\ndisk = \"8GiB\"\n[storage]\nupper = \"tmpfs\"\n[network]\nmode = \"proxy\"\nallow = [\"*.example.org\", \"pypi.org\", \"*.pythonhosted.org\"]\n[filesystem]\nread_only_root = false\n[syscalls]\nprofile = \"off\"\n[process]\nenv_pass = [\"NPM_TOKEN\"]\n"
	for _, seed := range [][2]string{
		{"", ""}, {fullV2, ""}, {fullV2, wide}, {defaultV2, wide},
		{"[limits]\ncpu = 0\nmemory = \"lots\"\npids = -1\nwall = \"0s\"\n", ""},
		{"[limits]\ncpu = \"unlimited\"\nmemory = \"unlimited\"\n[syscalls]\nprofile = \"off\"\n", ""},
		{"[network]\nmode = \"proxy\"\nallow = [\"api.example.org\", \"*.org\", \"\"]\n", wide},
		{"[network]\nmode = \"proxy\"\nallow = [\"api.example.org/raw\"]\n", "[network]\nmode = \"proxy\"\nallow = [\"*.example.org/raw\", \"api.example.org\"]\n"},
		{"", "[limits]\npids = 0\n"}, {"", "[network]\nmode = \"bridge\"\nallow = [\"*\"]\n"},
		{"[storage]\nupper = \"tmpfs\"\n", "[limits]\ndisk = \"unlimited\"\n"},
		{"[process]\nenv_pass = [\"NPM_TOKEN\", \"X=Y\"]\nworkdir = \"x\"\n[process.env]\nA = \"\\u0000\"\n", wide},
	} {
		f.Add(seed[0], seed[1])
	}
	f.Fuzz(func(t *testing.T, policyDoc, ceilingDoc string) {
		// The struct tags read anything of the right type, malformed values
		// included: Within has to stand on its own.
		var p Policy
		var c Ceiling
		if _, err := toml.Decode(policyDoc, &p); err != nil {
			return
		}
		if _, err := toml.Decode(ceilingDoc, &c); err != nil {
			return
		}
		vs := Within(p, c)
		n, unapplied, rvs := Resolve(p, c, enforcingAll())
		if !reflect.DeepEqual(vs, rvs) {
			t.Fatalf("Within says\n%s\nand Resolve, on a backend that enforces everything, says\n%s", lines(vs), lines(rvs))
		}
		if _, _, partial := Resolve(p, c, Capabilities{}); len(partial) == 0 {
			t.Fatal("a backend that reports nothing ran a policy")
		}
		if len(vs) != 0 {
			if !reflect.DeepEqual(n, Normal{}) || unapplied != nil {
				t.Fatalf("a refused policy left %+v, %v behind", n, unapplied)
			}
			return
		}
		if len(c.Check()) != 0 {
			t.Fatalf("a policy was accepted under a ceiling that is not valid:\n%s", c.Check())
		}
		checkUnderCeiling(t, n, c)
		if again := Within(policyOf(n), c); len(again) != 0 {
			t.Fatalf("the policy in force is not within the ceiling:\n%s", again)
		}
		if _, err := n.Hash(); err != nil {
			t.Fatal(err)
		}
	})
}
