package main

import (
	"strings"
	"testing"
)

// TestCheckSaysWhatTheHostLacks: check compares a policy with what a backend
// declares. When the backend has something to say about this host (no root,
// no runsc), check prints it and does not say the policy can be enforced.
func TestCheckSaysWhatTheHostLacks(t *testing.T) {
	for _, name := range []string{"native", "gvisor"} {
		b, err := pickBackend(name)
		if err != nil {
			t.Fatal(err)
		}
		notes := b.Capabilities().Notes
		code, out, stderr := runCLI("check", "-backend", name)
		if code != 0 {
			t.Fatalf("%s: exit %d, stderr %q", name, code, stderr)
		}
		if len(notes) == 0 {
			continue
		}
		if strings.Contains(out, "can enforce") {
			t.Errorf("%s: the host lacks something and check still says it can enforce:\n%s", name, out)
		}
		for _, n := range notes {
			if !strings.Contains(out, n) {
				t.Errorf("%s: check does not print the note %q:\n%s", name, n, out)
			}
		}
	}
}
