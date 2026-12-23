package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestExamplePoliciesAreAcceptedOrSaySo: an example policy either passes the
// check of this binary or says in its own text that this release refuses it.
func TestExamplePoliciesAreAcceptedOrSaySo(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "examples", "*.toml"))
	if err != nil {
		t.Fatal(err)
	}
	accepted := 0
	for _, f := range files {
		// The operator file is not a policy: check does not read it.
		if filepath.Base(f) == "operator-config.toml" {
			continue
		}
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		code, _, stderr := runCLI("check", f)
		if code == 0 {
			accepted++
			continue
		}
		if !strings.Contains(string(data), "0.1.0-alpha.1 refuses this file") {
			t.Errorf("%s: check exits %d and the file does not say so: %s", filepath.Base(f), code, stderr)
		}
	}
	if accepted == 0 {
		t.Error("no example policy is accepted by this binary")
	}
}
