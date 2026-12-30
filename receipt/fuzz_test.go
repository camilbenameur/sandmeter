package receipt

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// FuzzVerifyRecord gives the verifier two kinds of input: bytes as an
// envelope, and bytes as a payload that the key of the test vectors really
// signed. The second kind is what gets past the signature check, and so what
// reaches the decoders.
//
// Whatever the input, nothing panics. For what is accepted:
//
//   - the payload returned is the payload that was signed;
//   - a v2 record encodes back to exactly those bytes, so no two payloads
//     are accepted as the same record and no accepted payload has a second
//     reading;
//   - a v1 receipt is what the frozen decoder gives for those bytes;
//   - the summary of the record holds no control character.
func FuzzVerifyRecord(f *testing.F) {
	for _, name := range []string{"success", "failed", "killed", "oom"} {
		f.Add(readSeed(f, filepath.Join("testdata", "v1", name+".payload.json")), true)
		f.Add(readSeed(f, filepath.Join("testdata", "v1", name+".json")), false)
	}
	for _, kind := range kindsV2 {
		f.Add(readSeed(f, filepath.Join(v2Dir, kind+".payload.json")), true)
		f.Add(readSeed(f, filepath.Join(v2Dir, kind+".json")), false)
	}
	f.Add([]byte(`{"schema":"sandmeter.receipt/v3"}`), true)
	f.Add([]byte(`{"payloadType":"application/vnd.sandmeter.receipt+json","payload":"e30","signatures":[{"sig":""}]}`), false)
	stop, export := readSeed(f, filepath.Join(v2Dir, "stop.json")), readSeed(f, filepath.Join(v2Dir, "export.json"))
	f.Add(twoPayloads(f, "payload", export, "Payload", stop), false)
	f.Add(twoPayloads(f, "payload", export, "payload", stop), false)
	f.Add([]byte(nil), true)
	f.Add([]byte(nil), false)

	pub := vectorPub()
	f.Fuzz(func(t *testing.T, data []byte, signed bool) {
		envelope := data
		if signed {
			envelope = signPayload(t, data)
		}
		// The reader of the first engine and the chain take the same bytes.
		_, verifyErr := Verify(envelope, pub)
		if _, err := VerifyChain([][]byte{envelope, envelope}, pub); err != nil {
			t.Fatalf("VerifyChain returned an error for a valid key: %v", err)
		}

		v, err := VerifyRecord(envelope, pub)
		if err != nil {
			if verifyErr == nil {
				t.Fatal("Verify accepted what VerifyRecord refuses")
			}
			return
		}
		if signed && !bytes.Equal(v.Payload, data) {
			t.Fatalf("the payload returned is not the payload signed:\n %q\n %q", v.Payload, data)
		}
		if v.PayloadSHA256 != hexSHA256(v.Payload) || v.KeyID != KeyID(pub) {
			t.Fatalf("the result names the hash %s and the key %s", v.PayloadSHA256, v.KeyID)
		}
		switch {
		case v.V2 != nil && v.V1 == nil && v.Schema == SchemaV2:
			again, err := json.Marshal(*v.V2)
			if err != nil || !bytes.Equal(again, v.Payload) {
				t.Fatalf("an accepted v2 payload does not encode back to itself (%v):\n %q\n %q", err, v.Payload, again)
			}
			encoded, err := EncodeV2(*v.V2)
			if err != nil || !bytes.Equal(encoded, v.Payload) {
				t.Fatalf("the writer does not write what the reader accepted (%v):\n %q\n %q", err, v.Payload, encoded)
			}
			if verifyErr == nil {
				t.Fatal("the reader of v1 receipts returned a v2 record")
			}
		case v.V1 != nil && v.V2 == nil && v.Schema == SchemaV1:
			want, err := DecodeV1(v.Payload)
			if err != nil || !reflect.DeepEqual(*v.V1, want) {
				t.Fatalf("an accepted v1 payload is not what the frozen decoder reads (%v)", err)
			}
			if verifyErr != nil {
				t.Fatalf("VerifyRecord accepted a v1 receipt that Verify refuses: %v", verifyErr)
			}
		default:
			t.Fatalf("an accepted record has schema %q, v1 %v, v2 %v", v.Schema, v.V1 != nil, v.V2 != nil)
		}
		if r, bad := forbidden(Summarize(v)); bad {
			t.Fatalf("the summary of an accepted record holds the character %U:\n%q", r, Summarize(v))
		}
	})
}

func readSeed(f *testing.F, path string) []byte {
	f.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		f.Fatal(err)
	}
	return b
}

// FuzzParseKey gives the two key parsers arbitrary bytes. Nothing panics,
// and a key that is accepted survives being written in the form this
// package writes and read again.
func FuzzParseKey(f *testing.F) {
	private, err := MarshalPrivateKey(vectorKey())
	if err != nil {
		f.Fatal(err)
	}
	public, err := MarshalPublicKey(vectorPub())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(private)
	f.Add(public)
	f.Add(readSeed(f, filepath.Join("testdata", "v1", "key.pub")))
	f.Add(readSeed(f, filepath.Join("testdata", "v1", "key.pub.pem")))
	f.Add([]byte("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"))
	f.Add([]byte("-----BEGIN PRIVATE KEY-----\n"))
	f.Add(private[:len(private)/2])
	f.Add([]byte(nil))

	f.Fuzz(func(t *testing.T, data []byte) {
		if key, err := ParsePrivateKey(data); err == nil {
			text, err := MarshalPrivateKey(key)
			if err != nil {
				t.Fatalf("an accepted signing key cannot be written: %v", err)
			}
			back, err := ParsePrivateKey(text)
			if err != nil || !back.Equal(key) {
				t.Fatalf("an accepted signing key does not survive being written and read: %v", err)
			}
			// A key that was accepted signs, and its signature verifies.
			env, err := Sign(sample(), key)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Verify(env, key.Public().(ed25519.PublicKey)); err != nil {
				t.Fatalf("an accepted signing key signs what its public key does not verify: %v", err)
			}
		}
		if pub, err := ParsePublicKey(data); err == nil {
			text, err := MarshalPublicKey(pub)
			if err != nil {
				t.Fatalf("an accepted public key cannot be written: %v", err)
			}
			back, err := ParsePublicKey(text)
			if err != nil || !back.Equal(pub) || len(KeyID(pub)) != 16 {
				t.Fatalf("an accepted public key does not survive being written and read: %v", err)
			}
		}
	})
}
