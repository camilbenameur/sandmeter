//go:build !integration

package state

import "testing"

// runTests runs the tests of the package. The root tests, built with the
// integration tag, run in a mount namespace of their own: see
// run_integration_test.go.
func runTests(m *testing.M) int { return m.Run() }
