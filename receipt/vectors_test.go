package receipt

import (
	"bytes"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"testing"
)

// update rewrites the generated files this package's tests compare against:
// the v2 test vectors under testdata/v2 and the JSON Schemas under
// docs/schema. The v1 recordings are not among them: they are never written
// again.
//
//	go test ./receipt -run 'TestV2Vectors|TestSchemaFiles' -update
var update = flag.Bool("update", false, "rewrite the v2 test vectors and the JSON Schema files")

const v2Dir = "testdata/v2"

// vectorFiles returns every generated file of the v2 test vectors, by its
// path under testdata/v2.
//
// For each record kind: the envelope as SignRecord writes it, the payload
// (the signed bytes, no final newline) and the DSSE pre-authentication
// encoding in hexadecimal, which is what the Ed25519 signature is over.
func vectorFiles(t testing.TB) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	pub, err := MarshalPublicKey(vectorPub())
	if err != nil {
		t.Fatal(err)
	}
	files["key.pub.pem"] = pub

	for _, rec := range vectorRecords(t) {
		env, err := SignRecord(rec, vectorKey())
		if err != nil {
			t.Fatal(err)
		}
		payload, err := EncodeV2(rec)
		if err != nil {
			t.Fatal(err)
		}
		files[rec.Kind+".json"] = env
		files[rec.Kind+".payload.json"] = payload
		files[rec.Kind+".pae.hex"] = []byte(hex.EncodeToString(PAE(PayloadType, payload)) + "\n")
	}

	// A session of three records, under the names the service gives the
	// files of a session, and the same session with its middle record gone.
	chain := chainRecords(t)
	for i, env := range signAll(t, chain, vectorKey()) {
		name := fmt.Sprintf("%010d-%s.json", i+1, chain[i].Kind)
		files[filepath.Join("chain", name)] = env
		if i != 1 {
			files[filepath.Join("chain-broken", name)] = env
		}
	}
	return files
}

// readChainDir reads the envelopes of a directory in the order of their
// names, as a verifier that is handed a directory does.
func readChainDir(t *testing.T, dir string) [][]byte {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	var out [][]byte
	for _, name := range names {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

// TestV2Vectors holds the signed bytes of schema v2 in place. The files
// under testdata/v2 are what a verifier written from the specification is
// checked against, so a change that makes this test fail has changed a
// published format: it needs a new schema version, not new vectors.
func TestV2Vectors(t *testing.T) {
	want := vectorFiles(t)
	if *update {
		for name, content := range want {
			path := filepath.Join(v2Dir, name)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, content, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, content := range want {
		got, err := os.ReadFile(filepath.Join(v2Dir, name))
		if err != nil {
			t.Fatalf("%v (run the test with -update to write the vectors)", err)
		}
		if !bytes.Equal(got, content) {
			t.Errorf("%s is not what this build writes for the same record:\n file  %s\n build %s", name, got, content)
		}
	}
	// Nothing else is in the directories of the vectors: a file that no
	// test reads would be a vector nobody checks.
	for dir, extra := range map[string][]string{"": {"README.md", "shape.txt", "chain", "chain-broken"}, "chain": nil, "chain-broken": nil} {
		entries, err := os.ReadDir(filepath.Join(v2Dir, dir))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if _, ok := want[filepath.Join(dir, e.Name())]; !ok && !slices.Contains(extra, e.Name()) {
				t.Errorf("testdata/v2/%s is not a file of the vectors", filepath.Join(dir, e.Name()))
			}
		}
	}

	// From here on only the committed files are used, as a third party
	// would use them.
	pub, err := LoadPublicKey(filepath.Join(v2Dir, "key.pub.pem"))
	if err != nil {
		t.Fatal(err)
	}
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(v2Dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var session [][]byte
	for _, kind := range []string{KindCommand, KindSnapshot, KindInterrupted, KindRestore, KindExport, KindStop} {
		env := read(kind + ".json")
		session = append(session, env)
		v, err := VerifyRecord(env, pub)
		if err != nil {
			t.Errorf("%s: %v", kind, err)
			continue
		}
		if v.V2.Kind != kind {
			t.Errorf("%s.json holds a %s record", kind, v.V2.Kind)
		}
		payload := read(kind + ".payload.json")
		if !bytes.Equal(v.Payload, payload) {
			t.Errorf("%s: the payload of the envelope is not %s.payload.json", kind, kind)
		}
		pae, err := hex.DecodeString(string(bytes.TrimSpace(read(kind + ".pae.hex"))))
		if err != nil || !bytes.Equal(pae, PAE(PayloadType, payload)) {
			t.Errorf("%s: %s.pae.hex is not the pre-authentication encoding of the payload (%v)", kind, kind, err)
		}
		// The decoded record, signed again with the fixed key, is the same
		// envelope: nothing is lost by decoding, and nothing in the encoding
		// depends on anything but the record.
		again, err := SignRecord(*v.V2, vectorKey())
		if err != nil || !bytes.Equal(again, env) {
			t.Errorf("%s: signing the decoded record does not reproduce the envelope (%v)", kind, err)
		}
		reencoded, err := EncodeV2(*v.V2)
		if err != nil || !bytes.Equal(reencoded, payload) {
			t.Errorf("%s: the decoded record does not encode to the payload (%v)", kind, err)
		}
	}

	// The six records, in this order, are one session.
	rep, err := VerifyChain(session, pub)
	if err != nil || rep.Status != ChainComplete || rep.Records != 6 || len(rep.Interrupted) != 1 || rep.Interrupted[0].Seq != 3 || rep.Clean() {
		t.Errorf("the six vectors as a chain: %+v, %v", rep, err)
	}
	rep, err = VerifyChain(readChainDir(t, filepath.Join(v2Dir, "chain")), pub)
	if err != nil || !rep.Clean() || rep.Records != 3 || rep.Session != chainSession {
		t.Errorf("testdata/v2/chain: %+v, %v", rep, err)
	}
	rep, err = VerifyChain(readChainDir(t, filepath.Join(v2Dir, "chain-broken")), pub)
	if err != nil || rep.Status != ChainBroken || rep.FirstBad != 2 || rep.Records != 1 {
		t.Errorf("testdata/v2/chain-broken: %+v, %v", rep, err)
	}
}
