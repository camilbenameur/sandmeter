package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestReadmeCommands holds the commands the README tells a reader to type to
// what this binary accepts: a policy file it names exists and passes the
// check, and an escape run names the machine and the probe.
func TestReadmeCommands(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	policies := regexp.MustCompile(`-policy (\S+)`).FindAllStringSubmatch(string(data), -1)
	if len(policies) == 0 {
		t.Fatal("the README shows no -policy: the check below would pass on nothing")
	}
	for _, m := range policies {
		if code, _, stderr := runCLI("check", filepath.Join("..", "..", m[1])); code != 0 {
			t.Errorf("-policy %s: check exits %d: %s", m[1], code, stderr)
		}
	}
	escapes := regexp.MustCompile("sudo[^`\n]*sandmeter escape[^`\n]*").FindAllString(string(data), -1)
	if len(escapes) == 0 {
		t.Fatal("the README shows no escape run: the check below would pass on nothing")
	}
	for _, c := range escapes {
		if !strings.Contains(c, `SANDMETER_THROWAWAY_HOST="$(hostname)"`) || !strings.Contains(c, " -probe ") {
			t.Errorf("refused as written, it needs the name of the machine and -probe: %s", c)
		}
	}
}
