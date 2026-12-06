//go:build race

package egress

import "time"

// exitDelay is how long a binary built with the race detector sleeps
// before it exits, by default. The proxy process of the tests is such a
// binary when the tests are, and its environment is fixed, so the delay
// cannot be switched off for it.
const exitDelay = time.Second
