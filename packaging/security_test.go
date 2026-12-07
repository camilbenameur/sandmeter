package packaging

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestSecurityPolicy: the page tells a reporter how to reach the
// maintainers in private, without a personal address, and promises only
// what the task of answering allows.
func TestSecurityPolicy(t *testing.T) {
	text := read(t, "SECURITY.md")
	if m := regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`).FindString(text); m != "" {
		t.Errorf("the policy holds an address: %q", m)
	}
	flat := strings.Join(strings.Fields(text), " ")
	for _, want := range []string{
		"private vulnerability reporting",
		"within 14 days",
		"latest `0.y` release",
		"has not been audited by a third party",
		"(docs/threat-model.md)",
		"outside what its policy allows",
		"more than the operator's ceiling",
		"verifies and states something false",
		"writes outside the change set that was reviewed",
		"not a member of the `sandmeter` group",
		"corrupts memory",
		"A kernel vulnerability reachable through permitted system calls",
		"The preview backend",
		"Denial of service inside the documented limits",
		// A reporter whose repository has private reporting switched off
		// is told what to do, and is not left to a public issue with the
		// details in it.
		"button is not there",
		"with no detail of the flaw",
		"who can create a version tag",
	} {
		if !strings.Contains(flat, want) {
			t.Errorf("the policy lacks %q", want)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "docs/threat-model.md")); err != nil {
		t.Errorf("the policy links a page that does not exist: %v", err)
	}
}
