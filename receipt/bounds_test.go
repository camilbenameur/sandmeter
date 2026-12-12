package receipt

import (
	"bytes"
	"encoding/json"
	"errors"
	"runtime"
	"strings"
	"testing"
)

// TestShapeIsBoundedBeforeDecoding: a validly signed payload cannot make the
// verifier allocate in proportion to what the payload claims. A list of
// empty objects costs three bytes an element on the wire and hundreds in a
// struct.
func TestShapeIsBoundedBeforeDecoding(t *testing.T) {
	const schemaV1 = `"schema":"` + SchemaV1 + `"`
	const schemaV2 = `"schema":"` + SchemaV2 + `"`
	list := func(n int, elem string) string {
		return "[" + strings.Repeat(elem+",", n-1) + elem + "]"
	}
	// 2,000,000 empty entries: a 6 MB payload that cost 1.8 GB of
	// allocation before it was refused.
	entries := `{` + schemaV2 + `,"command":{"diff":{"entries":` + list(2_000_000, "{}") + `}}}`
	entriesV1 := `{` + schemaV1 + `,"diff":{"entries":` + list(2_000_000, "{}") + `}}`
	var manyLists strings.Builder
	manyLists.WriteString(`{` + schemaV2 + `,"x":[`)
	for i := 0; i < 25; i++ {
		if i > 0 {
			manyLists.WriteByte(',')
		}
		manyLists.WriteString(list(190_000, "0"))
	}
	manyLists.WriteString(`]}`)

	for name, c := range map[string]struct{ payload, text string }{
		"a list of empty entries":     {entries, "more than 200000 elements"},
		"the same in a v1 receipt":    {entriesV1, "more than 200000 elements"},
		"nesting":                     {`{` + schemaV2 + `,"x":` + strings.Repeat("[", 100) + strings.Repeat("]", 100) + `}`, "nested more than 32 deep"},
		"many lists, none too long":   {manyLists.String(), "values in all"},
		"an object with many members": {`{` + schemaV2 + `,"x":{` + strings.TrimSuffix(strings.Repeat(`"a":0,`, 250_000), ",") + `}}`, "more than 200000 elements"},
	} {
		envelope := signPayload(t, []byte(c.payload))
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		_, err := VerifyRecord(envelope, vectorPub())
		runtime.ReadMemStats(&after)
		if !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), c.text) {
			t.Errorf("%s: err = %v, want %v mentioning %q", name, err, ErrMalformed, c.text)
		}
		// The envelope, the payload and a few copies of it are the verifier's
		// cost; a decoded list would add a hundred times that.
		if grown := after.TotalAlloc - before.TotalAlloc; grown > uint64(8*len(c.payload))+(16<<20) {
			t.Errorf("%s: refusing a payload of %d bytes allocated %d bytes", name, len(c.payload), grown)
		}
		if c.payload == entriesV1 {
			continue
		}
		if _, err := DecodeV2([]byte(c.payload)); !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), c.text) {
			t.Errorf("%s: DecodeV2: %v", name, err)
		}
	}
}

// TestCheckShape: what counts, and what does not.
func TestCheckShape(t *testing.T) {
	list := func(n int) []byte {
		return []byte("[" + strings.Repeat("0,", n-1) + "0]")
	}
	for name, c := range map[string]struct {
		payload []byte
		ok      bool
	}{
		"the largest list":              {list(maxJSONListLen), true},
		"one element more":              {list(maxJSONListLen + 1), false},
		"the deepest nesting":           {[]byte(strings.Repeat("[", maxJSONDepth) + strings.Repeat("]", maxJSONDepth)), true},
		"one level more":                {[]byte(strings.Repeat("[", maxJSONDepth+1) + strings.Repeat("]", maxJSONDepth+1)), false},
		"brackets and commas in a text": {[]byte(`{"a":"[[[[,,,,]]]]\"[,,,","b":"\\"}`), true},
		"a text that ends in a slash":   {[]byte(`["\\",` + strings.Repeat(`"x",`, 10) + `1]`), true},
		"not JSON":                      {[]byte(`]]],,,[`), true},
		"empty":                         {nil, true},
	} {
		if err := checkPayloadBounds(c.payload); (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok = %v", name, err, c.ok)
		}
	}
	// The total covers a full list of entries with all their members.
	if maxJSONValues < 17*maxJSONListLen {
		t.Errorf("the total of %d values does not cover a diff of %d entries", maxJSONValues, maxJSONListLen)
	}
}

// TestPolicyHashErrorQuotesWhatTheRecordSays: the hash a record names is
// text of its signer's choosing, and the error that cites it reaches a
// terminal.
func TestPolicyHashErrorQuotesWhatTheRecordSays(t *testing.T) {
	rec := vectorCommand(vectorSession)
	rec.Command.PolicySHA256 = "\x1b[2Knot a hash"
	if err := normalize(&rec); err != nil {
		t.Fatal(err)
	}
	v2, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	v1 := readV1(t, "failed.payload.json")
	r, err := DecodeV1(v1)
	if err != nil {
		t.Fatal(err)
	}
	v1 = bytes.Replace(v1, []byte(`"policy_sha256":"`+r.PolicySHA256), []byte(`"policy_sha256":"\u001b[2K`), 1)
	for name, p := range map[string][]byte{"v2": v2, "v1": v1} {
		_, err := VerifyRecord(signPayload(t, p), vectorPub())
		if !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), "policy") {
			t.Errorf("%s: err = %v, want a refusal of the policy hash", name, err)
			continue
		}
		for _, r := range err.Error() {
			if r < ' ' || r == 0x7f {
				t.Errorf("%s: the error holds the control character %q: %q", name, r, err)
			}
		}
		if !strings.Contains(err.Error(), `\x1b[2K`) {
			t.Errorf("%s: the error does not show the escape quoted: %q", name, err)
		}
	}
}
