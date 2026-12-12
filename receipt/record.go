package receipt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

// Verified is what VerifyRecord returns: one record whose signature was
// checked, decoded by the structs of its own schema.
type Verified struct {
	// Schema is the schema string of the payload: SchemaV1 or SchemaV2.
	Schema string
	// V1 is the receipt when Schema is SchemaV1, else nil.
	V1 *ReceiptV1
	// V2 is the record when Schema is SchemaV2, else nil.
	V2 *RecordV2
	// Payload holds the signed bytes exactly as the envelope carried them.
	Payload []byte
	// PayloadSHA256 is the lower-case hexadecimal SHA-256 of Payload: the
	// value the next record of a v2 chain carries as its prev_sha256.
	PayloadSHA256 string
	// KeyID identifies the public key the signature was checked with.
	KeyID string
	// Origin says where that key came from. VerifyRecord cannot know and
	// leaves it empty; the caller states it with WithOrigin. An empty origin
	// counts as unpinned (see CheckOrigin).
	Origin KeyOrigin
}

// WithOrigin returns v with the origin of its key stated.
func (v Verified) WithOrigin(o KeyOrigin) Verified {
	v.Origin = o
	return v
}

// SignRecord returns the DSSE envelope of a v2 record, signed with key, as
// indented JSON that ends with a newline.
//
// The payload is the encoding/json form of the record without indentation.
// It is deterministic: the structs of schema v2 hold structs, slices and
// scalars only, so the members come in the order of their declaration. Two
// things are put in the one form the schema signs before encoding, on a
// copy: a time is converted to UTC, and a list that is nil becomes an empty
// list (a list is never null in a record).
//
// A record that VerifyRecord would refuse is not signed. In particular a
// string that is not valid UTF-8 is an error here: the encoder would replace
// its bad bytes, and two different values would be signed as the same text.
// The caller escapes such a name first (EscapeName, EscapeXattr).
func SignRecord(rec RecordV2, key ed25519.PrivateKey) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("sign record: the private key is not an Ed25519 key")
	}
	payload, err := EncodeV2(rec)
	if err != nil {
		return nil, fmt.Errorf("sign record: %w", err)
	}
	env, err := seal(payload, key)
	if err != nil {
		return nil, err
	}
	return append(env, '\n'), nil
}

// EncodeV2 returns the payload bytes of a v2 record: what SignRecord signs.
// It applies the same normalisation and the same refusals.
func EncodeV2(rec RecordV2) ([]byte, error) {
	if err := normalize(&rec); err != nil {
		return nil, err
	}
	if err := checkPolicyForm(rec.Command); err != nil {
		return nil, fmt.Errorf("encode record: %w", err)
	}
	payload, err := json.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("encode record: %w", err)
	}
	// Invariant: nothing leaves this function that DecodeV2 refuses. The
	// payload is read back by the verifier's own code, so the writer and the
	// reader cannot come to disagree on what a valid record is.
	if _, err := decodeV2(payload); err != nil {
		return nil, fmt.Errorf("encode record: %w", err)
	}
	return payload, nil
}

// checkPolicyForm refuses a command record whose policy bytes are not the
// bytes the payload will carry. The encoder writes an embedded policy in the
// compact form of encoding/json, with <, > and & escaped; a policy in any
// other form (indented, say) would go into the payload changed, and the hash
// the caller computed on it would not be the hash of what is signed. The
// refusal says so, because the error that follows from it otherwise reads as
// a wrong hash.
func checkPolicyForm(c *CommandV2) error {
	if c == nil || len(c.Policy) == 0 {
		return nil
	}
	carried, err := json.Marshal(c.Policy)
	if err != nil || bytes.Equal(carried, c.Policy) {
		// A policy that cannot be encoded again is refused where it is
		// parsed; this function only holds the form of one that can.
		return nil //nolint:nilerr // see above
	}
	return fmt.Errorf("command.policy: the policy must already be in the compact form of encoding/json, with <, > and & escaped, because the payload carries it in that form and policy_sha256 is the hash of the bytes carried; the policy given hashes to %s and the compact form to %s", sha256Hex(c.Policy), sha256Hex(carried))
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// VerifyRecord checks an envelope against pub and decodes its payload.
//
// It checks the payload type, then the Ed25519 signature over the DSSE
// pre-authentication encoding of the payload bytes as transmitted; every
// signature of the envelope is tried. Only then is the payload read: first
// its schema string, then the whole of it with the decoder of that schema. A
// v1 receipt goes through the frozen v1 structs. A v2 record is decoded
// strictly (DecodeV2). Any other schema is refused by name, and nothing of
// such a payload is read.
//
// In both versions a record that embeds its policy must carry the SHA-256 of
// those policy bytes as they stand in the payload.
func VerifyRecord(envelope []byte, pub ed25519.PublicKey) (Verified, error) {
	payload, err := open(envelope, pub)
	if err != nil {
		return Verified{}, err
	}
	schema, err := schemaOf(payload)
	if err != nil {
		return Verified{}, err
	}
	sum := sha256.Sum256(payload)
	v := Verified{Schema: schema, Payload: payload, PayloadSHA256: hex.EncodeToString(sum[:]), KeyID: KeyID(pub)}
	switch schema {
	case SchemaV1:
		r, err := decodeV1Checked(payload)
		if err != nil {
			return Verified{}, err
		}
		v.V1 = &r
	case SchemaV2:
		r, err := DecodeV2(payload)
		if err != nil {
			return Verified{}, err
		}
		v.V2 = &r
	default:
		return Verified{}, unknownSchema(schema)
	}
	return v, nil
}

// unknownSchema is the refusal of a payload whose schema this build has no
// decoder for.
func unknownSchema(schema string) error {
	return fmt.Errorf("%w %q: this build reads %q and %q", ErrUnknownSchema, clip(schema), SchemaV1, SchemaV2)
}

// decodeV1Checked decodes a v1 payload with the frozen decoder and checks
// the one thing a v1 receipt says about itself that can be checked: its
// policy hash.
func decodeV1Checked(payload []byte) (ReceiptV1, error) {
	r, err := DecodeV1(payload)
	if err != nil {
		return ReceiptV1{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	// Invariant: the hash is taken on the policy bytes exactly as they were
	// signed. The policy is never decoded into a struct and encoded again
	// for this: a policy struct that gained a key since the receipt was
	// written would encode to other bytes, and every older receipt would
	// stop matching its own hash.
	if got := PolicyHashV1(r.Policy); got != r.PolicySHA256 {
		return ReceiptV1{}, fmt.Errorf("%w: the policy in the receipt hashes to %s and the receipt says %q", ErrMalformed, got, clip(r.PolicySHA256))
	}
	return r, nil
}

// DecodeV2 decodes the payload of a schema v2 record. It does not check a
// signature; VerifyRecord does, then calls it.
//
// It is strict. The payload must be exactly the bytes that EncodeV2 writes
// for the record it decodes to. A member this schema does not have, a member
// that is missing, repeated, out of order or spelled in another case, a null
// where the schema has a value, white space between tokens, data after the
// record: each is an error. A reader that passed over any of these could
// pass over the one member that says "this list is incomplete", and two
// readers could disagree on what a signed record says.
//
// It then checks what a record must hold whoever reads it: exactly the block
// its kind names, a well-formed place in the chain, times in UTC, the hash of
// the embedded policy, values taken from the vocabulary of the schema, lists
// in their order and within their bounds, names written in their one form.
func DecodeV2(payload []byte) (RecordV2, error) {
	rec, err := decodeV2(payload)
	if err != nil {
		return RecordV2{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return rec, nil
}

func decodeV2(payload []byte) (RecordV2, error) {
	if !utf8.Valid(payload) {
		return RecordV2{}, errors.New("decode record: the payload is not valid UTF-8")
	}
	// Invariant: nothing is allocated for the payload before its shape is
	// known to be within bounds (see checkPayloadBounds).
	if err := checkPayloadBounds(payload); err != nil {
		return RecordV2{}, fmt.Errorf("decode record: %w", err)
	}
	var rec RecordV2
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return RecordV2{}, fmt.Errorf("decode record: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return RecordV2{}, errors.New("decode record: trailing data after the record")
	}
	if rec.Schema != SchemaV2 {
		return RecordV2{}, unknownSchema(rec.Schema)
	}
	if err := checkRecord(&rec); err != nil {
		return RecordV2{}, fmt.Errorf("invalid record: %w", err)
	}
	// Invariant: an accepted payload is byte for byte the encoding of the
	// record it decoded to. encoding/json alone would accept more (a key in
	// another case, a key twice, a null for a number), and each of those is a
	// payload that another verifier, written from the specification, reads
	// differently or refuses.
	again, err := json.Marshal(rec)
	if err != nil {
		return RecordV2{}, fmt.Errorf("decode record: %w", err)
	}
	if !bytes.Equal(again, payload) {
		return RecordV2{}, fmt.Errorf("decode record: the payload is not in the encoding of %s: it differs from that encoding at byte %d (a member is missing, repeated, out of order or spelled differently, or a value is written another way)", SchemaV2, firstDifference(again, payload))
	}
	return rec, nil
}

// firstDifference returns the offset of the first byte at which a and b
// differ.
func firstDifference(a, b []byte) int {
	n := min(len(a), len(b))
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return i
		}
	}
	return n
}
