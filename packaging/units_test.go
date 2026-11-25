package packaging

import (
	"strings"
	"testing"
)

// TestHardeningLinesAreMarked: a hardening option of the service unit that
// the end-to-end and escape jobs have not been seen to pass with is marked
// as such, so that nobody takes it for proven.
func TestHardeningLinesAreMarked(t *testing.T) {
	lines := strings.Split(read(t, "packaging/sandmeter.service"), "\n")
	const mark = "# to be proven by the end-to-end and escape jobs"
	marked := map[string]bool{}
	for i, line := range lines {
		key, _, ok := strings.Cut(line, "=")
		if !ok || strings.HasPrefix(line, "#") {
			continue
		}
		switch key {
		case "ProtectHome", "ProtectSystem", "ReadWritePaths", "PrivateTmp", "LimitCORE", "CapabilityBoundingSet":
			if i == 0 || lines[i-1] != mark {
				t.Errorf("%s is not preceded by the line %q", key, mark)
			}
			marked[key] = true
		}
	}
	if len(marked) != 6 {
		t.Errorf("hardening options found: %v, want six", marked)
	}
	u := unit(t, "sandmeter.service")
	if one(t, u, "Service.ProtectHome") != "yes" || one(t, u, "Service.ProtectSystem") != "strict" || one(t, u, "Service.PrivateTmp") != "yes" {
		t.Error("the service must run without the home directories, on a read-only system, with a private /tmp")
	}
	if one(t, u, "Service.KillMode") != "control-group" {
		t.Error("stopping the unit must kill every sandbox: KillMode=control-group")
	}
	// The set is written as what is taken away, and the two capabilities
	// the root side must never need are in it.
	set := one(t, u, "Service.CapabilityBoundingSet")
	if !strings.HasPrefix(set, "~") {
		t.Fatalf("CapabilityBoundingSet = %q: want a list of what is removed", set)
	}
	for _, capability := range []string{"CAP_NET_ADMIN", "CAP_SYS_PTRACE"} {
		if !strings.Contains(" "+strings.TrimPrefix(set, "~")+" ", " "+capability+" ") {
			t.Errorf("the service keeps %s", capability)
		}
	}
}
