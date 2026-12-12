//go:build !unix

package receipt

import "io/fs"

// On a system without Unix owners and modes this package verifies receipts
// and reads public keys; it does not load or create signing keys.
const privateKeysSupported = false

const (
	openNoFollow = 0
	openNonblock = 0
)

func ownerUID(fs.FileInfo) (uint32, bool) { return 0, false }
