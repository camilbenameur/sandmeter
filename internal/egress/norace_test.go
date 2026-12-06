//go:build !race

package egress

import "time"

// exitDelay is what the race detector adds to the exit of a process; see
// the other definition.
const exitDelay = time.Duration(0)
