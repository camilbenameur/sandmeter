//go:build !integration

package bench

import "testing"

// runTests is what TestMain runs. The integration tests go through
// testhost.Main instead (see baseline_integration_test.go).
func runTests(m *testing.M) int { return m.Run() }
