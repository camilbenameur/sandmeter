package receipt

import (
	"errors"
	"fmt"
)

// A signature says which key signed. Whether that key is the right one is a
// separate question, and the answer depends on where the verifier got the
// key. A key that arrived with the receipts it verifies, or that the service
// being judged handed over a moment ago, proves only that the files were not
// changed after someone signed them: whoever wrote the receipts could have
// written the key. This file gives that difference a name (KeyOrigin) and one
// rule for gates (CheckOrigin). trust.go is where the keys a user decided to
// trust are kept.

// KeyOrigin says where a verifier got the public key it used.
type KeyOrigin string

// The origins of a key.
const (
	// OriginPinned: the key was found in the verifier's own trust directory,
	// where an earlier, deliberate step had put it.
	OriginPinned KeyOrigin = "pinned"
	// OriginExplicit: the person or the job that runs the verifier named the
	// key, as a file it chose.
	OriginExplicit KeyOrigin = "explicit"
	// OriginUnpinned: the key came from anywhere else: from beside the
	// receipts, or from the service whose receipts are being verified.
	OriginUnpinned KeyOrigin = "unpinned"
)

// ErrUnpinned: a requirement was checked under a key that is not pinned, and
// the caller did not allow that.
var ErrUnpinned = errors.New("the key is not pinned")

// CheckOrigin is the rule a gate applies before it lets a verified record
// satisfy a requirement.
//
// Invariant: a requirement is met only under a key the verifier had a reason
// to trust before it saw the records: a pinned key, or one named explicitly.
// An unpinned key fails the requirement unless the caller allows it, and an
// origin that was never stated counts as unpinned. A job could otherwise
// generate a key, sign records that say what the gate wants to read and pass
// the gate with them.
func CheckOrigin(origin KeyOrigin, allowUnpinned bool) error {
	switch origin {
	case OriginPinned, OriginExplicit:
		return nil
	case OriginUnpinned, "":
		if allowUnpinned {
			return nil
		}
		return fmt.Errorf("%w: it came with the records it verifies, so it shows that they were not changed after signing and nothing about who signed them; pin the key or name it explicitly, or allow an unpinned key on purpose", ErrUnpinned)
	}
	return fmt.Errorf("%w: unknown key origin %q", ErrUnpinned, clip(string(origin)))
}
