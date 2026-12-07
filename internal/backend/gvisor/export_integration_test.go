//go:build integration && linux

package gvisor

import "github.com/camilbenameur/sandmeter/internal/sandbox"

// ForceMapping makes a backend of this package believe that the sandbox ids
// can search every directory on the way to a session, whatever the modes are.
// It exists for the one recorded experiment of the root tests: what runsc does
// with the mapped configuration under a state directory that is closed.
func ForceMapping(b sandbox.Backend) {
	b.(*backend).sys.unsearchable = func(string, uint32, uint32) (*blocker, error) { return nil, nil }
}
