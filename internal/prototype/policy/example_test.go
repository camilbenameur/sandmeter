package policy

import "testing"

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
