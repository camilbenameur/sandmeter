package receipt

import (
	"crypto/ed25519"
	"fmt"
	"unicode/utf8"
)

// This file is the writer and the reader of schema v1 in terms of Receipt,
// the type the first engine works with. They stay for as long as that engine
// does. New code signs with SignRecord and verifies with VerifyRecord, which
// reads both schema versions.

// Sign returns the DSSE envelope JSON for a v1 receipt, signed with key. The
// signature covers the canonical receipt bytes only; see the package comment
// for what that does and does not prove.
//
// An argument that is not valid UTF-8 is refused: JSON would write U+FFFD in
// the place of its bad bytes, and the signature would vouch for a command
// that nobody gave.
func Sign(r Receipt, key ed25519.PrivateKey) ([]byte, error) {
	for i, a := range r.Argv {
		if !utf8.ValidString(a) {
			return nil, fmt.Errorf("sign receipt: argv[%d] is not valid UTF-8", i)
		}
	}
	body, err := Canonical(r)
	if err != nil {
		return nil, fmt.Errorf("canonicalize receipt: %w", err)
	}
	return seal(body, key)
}

// Verify checks the envelope of a v1 receipt against pub and returns the
// receipt. It is VerifyRecord for callers that hold the Receipt type: the
// envelope and the signature are checked in the same way, the payload goes
// through the frozen v1 decoder, and the policy hash is checked on the signed
// bytes. A record of any other schema is refused by name.
func Verify(envelope []byte, pub ed25519.PublicKey) (Receipt, error) {
	payload, err := open(envelope, pub)
	if err != nil {
		return Receipt{}, err
	}
	schema, err := schemaOf(payload)
	if err != nil {
		return Receipt{}, err
	}
	if schema != SchemaV1 {
		return Receipt{}, fmt.Errorf("%w %q: Verify reads %q only", ErrUnknownSchema, clip(schema), SchemaV1)
	}
	r, err := decodeV1Checked(payload)
	if err != nil {
		return Receipt{}, err
	}
	return fromV1(r), nil
}
