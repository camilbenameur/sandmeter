//go:build linux

package state

import (
	"log/slog"

	"github.com/camilbenameur/sandmeter/internal/fsx"
)

// InPrivateMountNS reports whether this process is in a mount namespace of
// its own: another one than process 1's. When that cannot be found out,
// which is the case of a process that is not root, the answer is false:
// code that is about to mount treats "cannot tell" as "no".
func InPrivateMountNS() bool {
	private, err := fsx.InPrivateMountNS()
	if err != nil {
		slog.Debug("the mount namespace of this process cannot be compared with the host's", "err", err)
		return false
	}
	return private
}

// EnterPrivateMountNS is fsx.EnterPrivateMountNS: the client binary, which
// does not link this package, calls it too.
func EnterPrivateMountNS() error { return fsx.EnterPrivateMountNS() }
