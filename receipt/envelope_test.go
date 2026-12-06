package receipt

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestPAE(t *testing.T) {
	if got := string(PAE("type", []byte("body!"))); got != "DSSEv1 4 type 5 body!" {
		t.Fatalf("PAE = %q", got)
	}
	// The example of the DSSE specification.
	if got := string(PAE("http://example.com/HelloWorld", []byte("hello world"))); got != "DSSEv1 29 http://example.com/HelloWorld 11 hello world" {
		t.Fatalf("PAE = %q", got)
	}
	if got := string(PAE("", nil)); got != "DSSEv1 0  0 " {
		t.Fatalf("PAE of nothing = %q", got)
	}
}

// signedParts returns a payload that verifies (the stop record of the test
// vectors), its envelope and the signature in raw bytes.
func signedParts(t *testing.T) (payload []byte, env Envelope, sig []byte) {
	t.Helper()
	raw, err := SignRecord(vectorRecords(t)[5], vectorKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	payload, err = base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	sig, err = base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	if err != nil {
		t.Fatal(err)
	}
	return payload, env, sig
}

// TestEnvelopeIsReadAsDSSEAllows covers what the DSSE specification leaves
// to the writer and a verifier therefore has to take: more than one
// signature, a key id that is absent or wrong, either base64 alphabet,
// padding or none.
func TestEnvelopeIsReadAsDSSEAllows(t *testing.T) {
	payload, env, sig := signedParts(t)
	_, otherKey := newKey(t)
	otherSig := ed25519.Sign(otherKey, PAE(PayloadType, payload))
	std, url := base64.StdEncoding, base64.URLEncoding
	rawStd, rawURL := base64.RawStdEncoding, base64.RawURLEncoding

	// The alphabets differ only where a value has the bits for it: make sure
	// the payload and the signature of this test do.
	if !strings.ContainsAny(std.EncodeToString(sig), "+/") {
		t.Log("the signature of this vector has no character that differs between the alphabets")
	}

	withSigs := func(sigs ...Signature) Envelope {
		e := env
		e.Signatures = sigs
		return e
	}
	cases := map[string]Envelope{
		"as signed":                    env,
		"a bad signature, then a good": withSigs(Signature{KeyID: env.Signatures[0].KeyID, Sig: std.EncodeToString(otherSig)}, env.Signatures[0]),
		"a good one after garbage":     withSigs(Signature{Sig: "!!not base64!!"}, Signature{Sig: "AAAA"}, env.Signatures[0]),
		"no key id":                    withSigs(Signature{Sig: env.Signatures[0].Sig}),
		"the key id of another key":    withSigs(Signature{KeyID: "0000000000000000", Sig: env.Signatures[0].Sig}),
		"URL-safe signature":           withSigs(Signature{Sig: url.EncodeToString(sig)}),
		"unpadded signature":           withSigs(Signature{Sig: rawStd.EncodeToString(sig)}),
		"unpadded URL-safe signature":  withSigs(Signature{Sig: rawURL.EncodeToString(sig)}),
		"URL-safe payload":             {PayloadType: PayloadType, Payload: url.EncodeToString(payload), Signatures: env.Signatures},
		"unpadded payload":             {PayloadType: PayloadType, Payload: rawStd.EncodeToString(payload), Signatures: env.Signatures},
		"unpadded URL-safe payload":    {PayloadType: PayloadType, Payload: rawURL.EncodeToString(payload), Signatures: env.Signatures},
	}
	for name, e := range cases {
		v, err := VerifyRecord(envelopeJSON(t, e), vectorPub())
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !bytes.Equal(v.Payload, payload) || v.V2 == nil || v.V2.Kind != KindStop {
			t.Errorf("%s: verified another payload", name)
		}
	}

	// A member this package does not know is ignored in the envelope, which
	// is not signed, and nowhere else.
	extra := bytes.Replace(envelopeJSON(t, env), []byte(`{"payloadType"`), []byte(`{"mediaType":"x","payloadType"`), 1)
	if _, err := VerifyRecord(extra, vectorPub()); err != nil {
		t.Errorf("an envelope with an unknown member: %v", err)
	}

	// The v1 recordings, re-encoded the other way, verify too.
	v1 := readV1(t, "success.json")
	var v1env Envelope
	if err := json.Unmarshal(v1, &v1env); err != nil {
		t.Fatal(err)
	}
	p, _ := std.DecodeString(v1env.Payload)
	s, _ := std.DecodeString(v1env.Signatures[0].Sig)
	v1env.Payload, v1env.Signatures = rawURL.EncodeToString(p), []Signature{{Sig: rawURL.EncodeToString(s)}}
	if _, err := Verify(envelopeJSON(t, v1env), v1Key(t)); err != nil {
		t.Errorf("a v1 recording in URL-safe base64 without key id: %v", err)
	}
}

func TestEnvelopeIsRefused(t *testing.T) {
	payload, env, sig := signedParts(t)
	std := base64.StdEncoding

	many := env
	for len(many.Signatures) <= MaxSignatures {
		many.Signatures = append(many.Signatures, env.Signatures[0])
	}
	mixed := env
	mixed.Payload = "ab-_+/cd"
	otherType := env
	otherType.PayloadType = "application/vnd.in-toto+json"
	noSig := env
	noSig.Signatures = nil
	shortSig := env
	shortSig.Signatures = []Signature{{Sig: std.EncodeToString(sig[:63])}}
	flipped := bytes.Clone(sig)
	flipped[0] ^= 1
	badSig := env
	badSig.Signatures = []Signature{{KeyID: env.Signatures[0].KeyID, Sig: std.EncodeToString(flipped)}}
	// The signature is over the payload type too: a valid signature does not
	// carry over to an envelope that claims another type.
	retyped := signRaw(vectorKey(), "application/other", payload)
	retyped.PayloadType = PayloadType

	for name, c := range map[string]struct {
		env  []byte
		want error
		text string
	}{
		"another payload type":         {envelopeJSON(t, otherType), ErrMalformed, "payload type"},
		"signed under another type":    {envelopeJSON(t, retyped), ErrSignature, "does not match"},
		"no signature":                 {envelopeJSON(t, noSig), ErrSignature, "no signature"},
		"too many signatures":          {envelopeJSON(t, many), ErrMalformed, "signatures"},
		"mixed alphabets":              {envelopeJSON(t, mixed), ErrMalformed, "alphabets"},
		"a signature of 63 bytes":      {envelopeJSON(t, shortSig), ErrSignature, "none of the 1 signatures"},
		"a signature with one bit off": {envelopeJSON(t, badSig), ErrSignature, "does not match"},
		"two envelopes":                {append(envelopeJSON(t, env), envelopeJSON(t, env)...), ErrMalformed, "decode envelope"},
		"null":                         {[]byte("null"), ErrMalformed, "payload type"},
		"empty":                        {nil, ErrMalformed, "decode envelope"},
	} {
		_, err := VerifyRecord(c.env, vectorPub())
		if !errors.Is(err, c.want) || !strings.Contains(err.Error(), c.text) {
			t.Errorf("%s: err = %v, want %v mentioning %q", name, err, c.want, c.text)
		}
	}

	// An envelope over the size limit is refused before anything in it is
	// decoded: this one is not even JSON.
	huge := bytes.Repeat([]byte("x"), MaxEnvelopeBytes+1)
	if _, err := VerifyRecord(huge, vectorPub()); !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), "bytes") {
		t.Errorf("an envelope over the limit: %v", err)
	}
	if _, err := VerifyRecord(envelopeJSON(t, env), vectorPub()[:5]); err == nil {
		t.Error("a public key of 5 bytes was used")
	}
}

func TestDecodeBase64(t *testing.T) {
	for in, want := range map[string]string{
		"":         "",
		"aGk=":     "hi",
		"aGk":      "hi",
		"aGVsbG8=": "hello",
		"+/8=":     "\xfb\xff",
		"-_8":      "\xfb\xff",
		"-_8=":     "\xfb\xff",
	} {
		got, err := decodeBase64(in)
		if err != nil || string(got) != want {
			t.Errorf("decodeBase64(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"a", "aGk===", "aG=k", "aGl", "+_8=", "a b", "aGk=\x00"} {
		if got, err := decodeBase64(in); err == nil {
			t.Errorf("decodeBase64(%q) = %q, want an error", in, got)
		}
	}
}

func TestKeyID(t *testing.T) {
	// The key id of the v1 recordings: v1 receipts in the field carry it.
	if got := KeyID(v1Key(t)); got != "e3fe53e2a733fc90" {
		t.Errorf("KeyID = %s", got)
	}
}
