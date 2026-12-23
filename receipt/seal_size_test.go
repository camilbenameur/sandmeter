package receipt

import (
	"crypto/ed25519"
	"strings"
	"testing"
)

// What a verifier would refuse for its size is not signed: the run has to fail
// then, not later when somebody reads the receipt.
func TestSignRefusesWhatNoVerifierReads(t *testing.T) {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	r := Receipt{Schema: SchemaV1, Argv: []string{strings.Repeat("x", MaxEnvelopeBytes*3/4)}}
	env, err := Sign(r, key)
	if err == nil || !strings.Contains(err.Error(), "bytes") {
		t.Fatalf("an envelope of %d bytes was signed, the limit is %d (err %v)", len(env), MaxEnvelopeBytes, err)
	}
}
