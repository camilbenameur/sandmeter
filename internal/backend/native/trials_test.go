//go:build linux

package native

import (
	"context"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/hostprobe"
	"github.com/camilbenameur/sandmeter/policy"
)

// TestTrialsAreAnsweredUnknownUntilBuilt: the stub supplies nothing, and
// what it supplies is never taken for a yes. Replacing the stub by the real
// trials must keep every key a check the table marks as a trial of this
// backend.
func TestTrialsAreAnsweredUnknownUntilBuilt(t *testing.T) {
	trials := Trials()
	for id := range trials {
		spec, ok := hostprobe.SpecOf(id)
		if !ok || !spec.Trial || spec.Backend != policy.BackendNative {
			t.Errorf("Trials supplies %q, which is not a trial check of the native backend", id)
		}
	}
	for _, id := range []hostprobe.CheckID{hostprobe.CheckUsernsLimit, hostprobe.CheckProxyListener} {
		if trials[id] != nil {
			continue
		}
		c := trials.Answer(context.Background(), id)
		if c.Outcome != hostprobe.Unknown || !strings.Contains(c.Detail, "no trial") {
			t.Errorf("%s without a trial is answered %+v", id, c)
		}
	}
}
