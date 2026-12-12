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
		case "ProtectHome", "ProtectSystem", "ReadWritePaths", "PrivateTmp", "LimitCORE", "CapabilityBoundingSet", "UMask":
			if i == 0 || lines[i-1] != mark {
				t.Errorf("%s is not preceded by the line %q", key, mark)
			}
			marked[key] = true
		}
	}
	if len(marked) != 7 {
		t.Errorf("hardening options found: %v, want seven", marked)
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

// TestAggregateLimits: the budgets and the limits of a policy are per user
// and per session, and nothing in them bounds the sum. The slice that the
// service runs in does, and the service creates every file private unless
// the code says otherwise.
func TestAggregateLimits(t *testing.T) {
	u := unit(t, "sandmeter.service")
	if one(t, u, "Service.UMask") != "0077" {
		t.Error("the service must have UMask=0077: a file the code forgot to give a mode is private")
	}
	slice := one(t, u, "Service.Slice")
	if slice != "sandmeter.slice" {
		t.Fatalf("Slice = %q", slice)
	}
	s := unit(t, slice)
	for _, key := range []string{"Slice.MemoryHigh", "Slice.TasksMax"} {
		v := one(t, s, key)
		if !strings.HasSuffix(v, "%") || v == "100%" {
			t.Errorf("%s = %q: the slice must bound all sandboxes together, below the whole host", key, v)
		}
	}
	lines := strings.Split(read(t, "packaging/sandmeter.slice"), "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "MemoryHigh=") || strings.HasPrefix(line, "TasksMax=") {
			if i == 0 || lines[i-1] != "# to be proven by the end-to-end and escape jobs" {
				t.Errorf("%q is not marked as unproven", line)
			}
		}
	}
}
