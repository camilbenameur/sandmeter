package receipt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// PayloadType is the DSSE payloadType of a receipt, in every schema version.
// The schema string inside the payload says which version it is.
const PayloadType = "application/vnd.sandmeter.receipt+json"

// MaxEnvelopeBytes is the largest envelope a verifier reads. A larger one is
// refused before anything in it is decoded. The budgets of a diff keep a real
// record far below.
const MaxEnvelopeBytes = 64 << 20

// MaxSignatures is the largest number of signatures an envelope may carry.
// Every signature is tried, so the bound is what keeps a file that someone
// else wrote from costing a verifier more than a few milliseconds.
const MaxSignatures = 64

// Errors of verification. Each is wrapped with what was found.
var (
	// ErrMalformed: the envelope or its payload does not follow the format.
	ErrMalformed = errors.New("malformed receipt")
	// ErrSignature: no signature of the envelope was made with the key over
	// this payload.
	ErrSignature = errors.New("signature check failed")
	// ErrUnknownSchema: the payload names a schema this build does not know.
	// Nothing of it is read.
	ErrUnknownSchema = errors.New("unsupported schema")
)

// Envelope is a DSSE envelope (github.com/secure-systems-lab/dsse).
type Envelope struct {
	PayloadType string `json:"payloadType"`
	// Payload is the base64 encoding of the signed bytes. This package
	// writes the standard alphabet with padding and reads the standard and
	// the URL-safe alphabets, padded or not.
	Payload    string      `json:"payload"`
	Signatures []Signature `json:"signatures"`
}

// Signature is one DSSE signature.
type Signature struct {
	// KeyID is a hint for finding the key and nothing else: it is not signed,
	// may be absent, and never decides whether a signature is tried.
	KeyID string `json:"keyid"`
	// Sig is the base64 encoding of the signature, read like Payload.
	Sig string `json:"sig"`
}

// PAE returns the DSSE pre-authentication encoding of a payload, the bytes
// that are signed:
//
//	"DSSEv1" SP LEN(type) SP type SP LEN(payload) SP payload
//
// where SP is one space and LEN is the length in bytes, in decimal ASCII
// without leading zeros.
func PAE(payloadType string, payload []byte) []byte {
	var b bytes.Buffer
	b.Grow(len(payloadType) + len(payload) + 32)
	b.WriteString("DSSEv1 ")
	b.WriteString(strconv.Itoa(len(payloadType)))
	b.WriteByte(' ')
	b.WriteString(payloadType)
	b.WriteByte(' ')
	b.WriteString(strconv.Itoa(len(payload)))
	b.WriteByte(' ')
	b.Write(payload)
	return b.Bytes()
}

// KeyID is the identifier of a public key: the first 16 hexadecimal digits of
// the SHA-256 of its 32 raw bytes.
func KeyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:])[:16]
}

// seal signs payload with key and returns the envelope as indented JSON.
func seal(payload []byte, key ed25519.PrivateKey) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("sign receipt: the private key is not an Ed25519 key")
	}
	sig := ed25519.Sign(key, PAE(PayloadType, payload))
	env := Envelope{
		PayloadType: PayloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures: []Signature{{
			KeyID: KeyID(key.Public().(ed25519.PublicKey)),
			Sig:   base64.StdEncoding.EncodeToString(sig),
		}},
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode envelope: %w", err)
	}
	// What this package would refuse to read is not a receipt: say so here,
	// not to the person who verifies it later.
	if len(out) > MaxEnvelopeBytes {
		return nil, fmt.Errorf("sign receipt: the envelope would be %d bytes, more than the %d a receipt may be", len(out), MaxEnvelopeBytes)
	}
	return out, nil
}

// open is the part of verification that every schema shares. It returns the
// payload bytes of an envelope once one of its signatures was found to be
// pub's.
//
// Invariant: no byte of the payload is interpreted before this function
// returns nil. The signature is checked over the payload bytes as they were
// transmitted (their base64 decoding), never over a re-encoding of anything
// decoded from them.
func open(envelope []byte, pub ed25519.PublicKey) ([]byte, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("verify receipt: the public key is not an Ed25519 key")
	}
	if len(envelope) > MaxEnvelopeBytes {
		return nil, fmt.Errorf("%w: the envelope is %d bytes, more than the %d a receipt may be", ErrMalformed, len(envelope), MaxEnvelopeBytes)
	}
	// Members this package does not know are ignored here, and only here: the
	// envelope is not signed, so nothing in it can change what the payload
	// says.
	//
	// Invariant: a member is known under its exact name only, and an object
	// that names one twice is refused. encoding/json would take "Payload" for
	// "payload" and keep the last of two, and so read another payload than
	// the verifier that asks for the member by its name. The error may quote
	// a name of the file in full.
	var env Envelope
	if err := jsonv2.Unmarshal(envelope, &env); err != nil {
		return nil, fmt.Errorf("%w: decode envelope: %s", ErrMalformed, clip(err.Error()))
	}
	if env.PayloadType != PayloadType {
		return nil, fmt.Errorf("%w: unexpected payload type %q, want %q", ErrMalformed, clip(env.PayloadType), PayloadType)
	}
	payload, err := decodeBase64(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("%w: decode payload: %w", ErrMalformed, err)
	}
	if len(env.Signatures) == 0 {
		return nil, fmt.Errorf("%w: the envelope carries no signature", ErrSignature)
	}
	if len(env.Signatures) > MaxSignatures {
		return nil, fmt.Errorf("%w: the envelope carries %d signatures, more than the %d a verifier tries", ErrMalformed, len(env.Signatures), MaxSignatures)
	}
	// Every signature is tried. The key id of a signature is a hint that DSSE
	// allows to be absent or wrong, so it selects nothing; it only makes the
	// error more precise when the one signature that names this key is bad.
	id := KeyID(pub)
	msg := PAE(env.PayloadType, payload)
	named := false
	for _, s := range env.Signatures {
		if s.KeyID == id {
			named = true
		}
		sig, err := decodeBase64(s.Sig)
		if err != nil || len(sig) != ed25519.SignatureSize {
			continue
		}
		if ed25519.Verify(pub, msg, sig) {
			return payload, nil
		}
	}
	if named {
		return nil, fmt.Errorf("%w: the signature of key %s does not match the payload", ErrSignature, id)
	}
	return nil, fmt.Errorf("%w: none of the %d signatures was made by key %s", ErrSignature, len(env.Signatures), id)
}

// decodeBase64 reads the two alphabets of RFC 4648, with or without padding,
// as DSSE asks of a verifier. A text that mixes the alphabets, or whose last
// character carries bits that belong to no byte, is refused.
func decodeBase64(s string) ([]byte, error) {
	enc := base64.RawStdEncoding
	if strings.ContainsAny(s, "-_") {
		if strings.ContainsAny(s, "+/") {
			return nil, errors.New("base64 text mixes the standard and the URL-safe alphabets")
		}
		enc = base64.RawURLEncoding
	}
	// Padding is at most two characters. It is taken off here, and the
	// decoder then refuses any that is left, in the middle or in excess.
	for i := 0; i < 2; i++ {
		s = strings.TrimSuffix(s, "=")
	}
	return enc.Strict().DecodeString(s)
}

// clip shortens a text that came from a file before it is quoted in an
// error.
func clip(s string) string {
	const limit = 80
	if len(s) <= limit {
		return s
	}
	return s[:limit] + "..."
}

// schemaHeader is the one field every receipt payload has, whatever its
// schema.
type schemaHeader struct {
	Schema string `json:"schema"`
}

// schemaOf reads the schema string of a payload and nothing else. The
// decoder of that schema then reads the whole payload again and applies its
// own strictness.
func schemaOf(payload []byte) (string, error) {
	// Invariant: the bounds on the shape of a payload are checked before any
	// reader of either schema decodes it (see checkPayloadBounds).
	if err := checkPayloadBounds(payload); err != nil {
		return "", fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	var head schemaHeader
	if err := json.NewDecoder(bytes.NewReader(payload)).Decode(&head); err != nil {
		return "", fmt.Errorf("%w: decode receipt: %w", ErrMalformed, err)
	}
	return head.Schema, nil
}
