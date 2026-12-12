//go:build integration

package state

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/testhost"
)

// runTests runs the tests of the package in a mount namespace of their own,
// as the code under test requires of a process that mounts, and fails the
// binary when a runner that was meant to run the root tests ran none.
//
// A process that is started with rootHelperEnv set is a helper of the root
// tests (see root_integration_test.go) and does what it names instead.
func runTests(m *testing.M) int {
	if name := os.Getenv(rootHelperEnv); name != "" {
		return runRootHelper(name)
	}
	if err := EnterPrivateMountNS(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return testhost.Main(m)
}

// helperArgs is what a helper of the root tests is told, as JSON in
// rootArgsEnv.
type helperArgs struct {
	// State is the state directory, Image the directory of an image layer
	// and CgroupParent the cgroup parent of the sessions' groups.
	State, Image, CgroupParent string
}

func readHelperArgs() (helperArgs, error) {
	var a helperArgs
	err := json.Unmarshal([]byte(os.Getenv(rootArgsEnv)), &a)
	return a, err
}
