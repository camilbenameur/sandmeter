//go:build linux

package native

import (
	"testing"

	"github.com/camilbenameur/sandmeter/internal/caps"
)

// The second stage drops to maskOf(caps.Kept()), the first to
// maskOf(caps.Init()), and the supervisor then expects caps.Mask() and
// caps.InitMask() of what it reads back: the two routes to the same number
// must agree, or every command would be refused, or worse, a wider set would
// be accepted for the one that was dropped to.
func TestWhatIsDroppedToIsWhatIsExpected(t *testing.T) {
	if got, want := maskOf(caps.Kept()), caps.Mask(); got != want {
		t.Errorf("the second stage drops to %016x and the supervisor expects %016x", got, want)
	}
	if got, want := maskOf(caps.Init()), caps.InitMask(); got != want {
		t.Errorf("the init drops to %016x and the supervisor expects %016x", got, want)
	}
	if maskOf(nil) != 0 {
		t.Error("an empty list is not the empty mask")
	}
	if got := maskOf([]caps.Cap{{Number: 0}, {Number: 63}}); got != 1|1<<63 {
		t.Errorf("capabilities 0 and 63 are %x", got)
	}
	// The init keeps less than the command.
	if caps.InitMask()&^caps.Mask() != 0 {
		t.Errorf("the init keeps %016x, which the command does not", caps.InitMask()&^caps.Mask())
	}
}
