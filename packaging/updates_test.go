package packaging

import (
	"strings"
	"testing"
)

func TestDependencyUpdates(t *testing.T) {
	text := read(t, ".github/dependabot.yml")
	blocks := strings.Split(text, "  - package-ecosystem: ")[1:]
	var kinds []string
	for _, block := range blocks {
		kind, _, _ := strings.Cut(block, "\n")
		kinds = append(kinds, kind)
		for _, want := range []string{"directory: /\n", "interval: weekly\n", "default-days: 7\n", "open-pull-requests-limit: 5\n"} {
			if !strings.Contains(block, want) {
				t.Errorf("updates of %s lack %q", kind, strings.TrimSpace(want))
			}
		}
	}
	if strings.Join(kinds, " ") != "gomod github-actions" {
		t.Errorf("updates are configured for %v, want Go modules and workflow actions", kinds)
	}
}
