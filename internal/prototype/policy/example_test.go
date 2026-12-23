package policy

import (
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
)

// defaultFile is the default policy as the first release shipped it in
// examples/default.toml. That file is now written in the second schema,
// which this package does not read; the text is kept here so that the
// prototype is still held to its own default.
const defaultFile = `
[limits]
cpu = 1.0          # cores
memory = "512MiB"  # hard limit, the sandbox is OOM-killed above it
pids = 256         # maximum number of tasks
wall = "60s"       # maximum run time of one command

[network]
mode = "none"      # "none" (loopback only) or "allowlist"
allow = []         # "host:port" entries for mode = "allowlist"

[filesystem]
read_only_root = true   # only /tmp and /workspace are writable (and diffed)

[syscalls]
filter = "default" # "default" or "off"
`

func TestExampleFileIsTheDefault(t *testing.T) {
	p, err := Parse([]byte(defaultFile))
	if err != nil {
		t.Fatal(err)
	}
	if p.Hash() != Default().Hash() {
		t.Fatalf("the default policy file drifted from Default():\n%+v\n%+v", p, Default())
	}
}

// TestAllowlistExample: examples/allowlist.toml is the file the README gives
// to the run command, so this package has to read it.
func TestAllowlistExample(t *testing.T) {
	p, err := Load("../../../examples/allowlist.toml")
	if err != nil {
		t.Fatal(err)
	}
	spec, err := p.Validate(allCaps())
	if err != nil {
		t.Fatal(err)
	}
	if spec.Network != sandbox.NetworkAllowlist {
		t.Fatalf("network mode %q, want %q", spec.Network, sandbox.NetworkAllowlist)
	}
}

// TestSecondSchemaIsRefusedByName: the other example policies have a version
// key, and the refusal has to say that this is what is not read.
func TestSecondSchemaIsRefusedByName(t *testing.T) {
	for _, name := range []string{"default.toml", "ci.toml", "proxy.toml"} {
		_, err := Load("../../../examples/" + name)
		if err == nil || !strings.Contains(err.Error(), `a file with a "version" key`) {
			t.Errorf("%s: got %v, want a refusal that names the version key", name, err)
		}
	}
}

// TestSecondSchemaValueIsRefusedByName: a value that only the second schema
// has, such as "unlimited", must not hide that the version key is the reason.
func TestSecondSchemaValueIsRefusedByName(t *testing.T) {
	_, err := Parse([]byte("version = 2\n[limits]\ncpu = \"unlimited\"\n"))
	if err == nil || !strings.Contains(err.Error(), `a file with a "version" key`) {
		t.Fatalf("got %v, want a refusal that names the version key", err)
	}
}
