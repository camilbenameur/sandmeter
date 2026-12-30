package receipt

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// signPayload wraps arbitrary bytes in an envelope that the key of the test
// vectors really signed: what a verifier is shown when the signer itself
// wrote something the schema does not have.
func signPayload(t testing.TB, payload []byte) []byte {
	t.Helper()
	b, err := json.Marshal(signRaw(vectorKey(), PayloadType, payload))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSignRecordRoundTrip(t *testing.T) {
	for _, recs := range [][]RecordV2{vectorRecords(t), chainRecords(t)} {
		for _, rec := range recs {
			env, err := SignRecord(rec, vectorKey())
			if err != nil {
				t.Fatalf("%s: %v", rec.Kind, err)
			}
			if !bytes.HasSuffix(env, []byte("}\n")) {
				t.Errorf("%s: the envelope does not end with one newline", rec.Kind)
			}
			v, err := VerifyRecord(env, vectorPub())
			if err != nil {
				t.Fatalf("%s: %v", rec.Kind, err)
			}
			if v.Schema != SchemaV2 || v.V1 != nil || v.V2 == nil || v.KeyID != KeyID(vectorPub()) || v.PayloadSHA256 != hexSHA256(v.Payload) || v.Origin != "" {
				t.Errorf("%s: VerifyRecord returned %+v", rec.Kind, v)
			}
			// What was decoded encodes to the signed bytes, and signing it
			// again gives the same envelope: Ed25519 is deterministic.
			again, err := EncodeV2(*v.V2)
			if err != nil || !bytes.Equal(again, v.Payload) {
				t.Errorf("%s: the decoded record encodes to\n %s\nand the payload is\n %s (%v)", rec.Kind, again, v.Payload, err)
			}
			env2, err := SignRecord(*v.V2, vectorKey())
			if err != nil || !bytes.Equal(env2, env) {
				t.Errorf("%s: signing the decoded record gives another envelope (%v)", rec.Kind, err)
			}
			if got := v.WithOrigin(OriginPinned); got.Origin != OriginPinned || v.Origin != "" {
				t.Errorf("%s: WithOrigin changed its receiver or nothing", rec.Kind)
			}
		}
	}
	if _, err := SignRecord(vectorRecords(t)[0], vectorKey()[:10]); err == nil {
		t.Error("SignRecord took a key of 10 bytes")
	}
}

// TestSignRecordWritesOneForm: a nil list is signed as an empty list and a
// time in any zone as UTC, on a copy: the caller's record is not written to.
func TestSignRecordWritesOneForm(t *testing.T) {
	zone := time.FixedZone("east", 5*3600)
	rec := vectorCommand(vectorSession)
	c := rec.Command
	rec.Time = rec.Time.In(zone)
	c.StartedAt, c.FinishedAt = c.StartedAt.In(zone), c.FinishedAt.In(zone)
	c.EnvNames, c.Image.DiffIDs, c.Network.Flows, c.Errors, c.Diff.Reasons = nil, nil, nil, nil, nil
	c.Enforcement.Controls, c.Enforcement.Observed.Settings, c.Enforcement.Observed.Runtime = nil, nil, nil
	c.Workspace.Superseded, c.Workspace.SupersededTotal = nil, 0
	for i := range c.Diff.Entries {
		c.Diff.Entries[i].Xattrs = nil
	}
	entries := c.Diff.Entries

	payload, err := EncodeV2(rec)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"env_names":[]`, `"diff_ids":[]`, `"flows":[]`, `"errors":[]`, `"reasons":[]`, `"controls":[]`, `"settings":[]`, `"runtime":[]`, `"superseded":[]`, `"xattrs":[]`,
		`"time":"2026-11-18T09:30:03Z"`, `"started_at":"2026-11-18T09:30:00Z"`, `"finished_at":"2026-11-18T09:30:02.5Z"`,
	} {
		if !bytes.Contains(payload, []byte(want)) {
			t.Errorf("the payload lacks %s", want)
		}
	}
	for _, list := range []string{"argv", "env_names", "diff_ids", "flows", "errors", "reasons", "controls", "settings", "runtime", "superseded", "xattrs", "entries"} {
		if bytes.Contains(payload, []byte(`"`+list+`":null`)) {
			t.Errorf("the list %q is signed as null", list)
		}
	}

	// The caller's record is as it was.
	if c.EnvNames != nil || c.Errors != nil || c.Network.Flows != nil || entries[0].Xattrs != nil || rec.Command.Diff.Entries[3].Xattrs != nil {
		t.Error("SignRecord wrote to a list of the caller's record")
	}
	if rec.Time.Location() != zone || c.StartedAt.Location() != zone {
		t.Error("SignRecord changed a time of the caller's record")
	}
}

func TestSignRecordRefusesTextThatIsNotUTF8(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*RecordV2)
		where  string
	}{
		"argv":        {func(r *RecordV2) { r.Command.Argv[1] = "\xff" }, "command.argv[1]"},
		"env name":    {func(r *RecordV2) { r.Command.EnvNames[0] = "A\xc3" }, "command.env_names[0]"},
		"path":        {func(r *RecordV2) { r.Command.Diff.Entries[2].Path = "workspace/l\xe9" }, "command.diff.entries[2].path"},
		"link target": {func(r *RecordV2) { r.Command.Diff.Entries[2].Target = "\xfe" }, "command.diff.entries[2].target"},
		"xattr":       {func(r *RecordV2) { r.Command.Diff.Entries[3].Xattrs[0] = "user.\xff" }, "command.diff.entries[3].xattrs[0]"},
		"flow name":   {func(r *RecordV2) { r.Command.Network.Flows[1].Name = "\x80.example" }, "command.network.flows[1].name"},
		"error":       {func(r *RecordV2) { r.Command.Errors = []string{"ok", "bad \xff"} }, "command.errors[1]"},
		"kernel":      {func(r *RecordV2) { r.Host.Kernel = "\xff" }, "host.kernel"},
		"policy": {func(r *RecordV2) {
			r.Command.Policy = json.RawMessage("{\"a\":\"\xff\"}")
			r.Command.PolicySHA256 = hexSHA256(r.Command.Policy)
		}, "command.policy"},
	} {
		rec := vectorCommand(vectorSession)
		c.change(&rec)
		_, err := SignRecord(rec, vectorKey())
		if err == nil || !strings.Contains(err.Error(), c.where+":") || !strings.Contains(err.Error(), "UTF-8") {
			t.Errorf("%s: err = %v, want a refusal that names %s", name, err, c.where)
		}
	}
	// The same name, escaped as the schema says, is signed.
	rec := vectorCommand(vectorSession)
	e := &rec.Command.Diff.Entries[5]
	e.Path, e.PathEscaped = EscapeName("workspace/l\xe9")
	if _, err := SignRecord(rec, vectorKey()); err != nil {
		t.Errorf("an escaped name: %v", err)
	}
}

// TestV2IsStrict gives the verifier payloads that the key really signed and
// that are not records of schema v2. Each must be refused, with the reason.
func TestV2IsStrict(t *testing.T) {
	recs := vectorRecords(t)
	stop, err := EncodeV2(recs[5])
	if err != nil {
		t.Fatal(err)
	}
	command, err := EncodeV2(recs[0])
	if err != nil {
		t.Fatal(err)
	}
	sub := func(payload []byte, old, new string) []byte {
		t.Helper()
		if !bytes.Contains(payload, []byte(old)) {
			t.Fatalf("the payload does not hold %s", old)
		}
		return bytes.Replace(payload, []byte(old), []byte(new), 1)
	}
	// An escape that spells the letter r: the same text, other bytes.
	backslash := string(rune(92))
	otherPolicy := strings.Replace(vectorPolicy, `"pids":256`, `"pids":512`, 1)

	for name, c := range map[string]struct {
		payload []byte
		want    error
		text    string
	}{
		"an unknown member":           {sub(stop, `{"schema"`, `{"extra":1,"schema"`), ErrMalformed, `unknown field "extra"`},
		"an unknown nested member":    {sub(stop, `"host":{`, `"host":{"extra":1,`), ErrMalformed, `unknown field "extra"`},
		"an unknown member at depth":  {sub(command, `"counts":{`, `"counts":{"renamed":0,`), ErrMalformed, `unknown field "renamed"`},
		"schema v3":                   {sub(stop, `sandmeter.receipt/v2`, `sandmeter.receipt/v3`), ErrUnknownSchema, `"sandmeter.receipt/v3"`},
		"no schema":                   {sub(stop, `"schema":"sandmeter.receipt/v2",`, ``), ErrUnknownSchema, `""`},
		"trailing data":               {append(bytes.Clone(stop), ` {}`...), ErrMalformed, "trailing data"},
		"a trailing newline":          {append(bytes.Clone(stop), '\n'), ErrMalformed, "not in the encoding"},
		"white space between tokens":  {sub(stop, `"kind":"stop"`, `"kind": "stop"`), ErrMalformed, "not in the encoding"},
		"no kind":                     {sub(stop, `"kind":"stop",`, ``), ErrMalformed, "kind"},
		"an unknown kind":             {sub(stop, `"kind":"stop"`, `"kind":"session.end"`), ErrMalformed, "not a record kind"},
		"a missing member":            {sub(stop, `"uid":1000,`, ``), ErrMalformed, "not in the encoding"},
		"a member in another case":    {sub(stop, `"uid":1000`, `"UID":1000`), ErrMalformed, "not in the encoding"},
		"a member twice":              {sub(stop, `"uid":1000`, `"uid":0,"uid":1000`), ErrMalformed, "not in the encoding"},
		"members out of order":        {sub(stop, `"reason":"requested","error":""`, `"error":"","reason":"requested"`), ErrMalformed, "not in the encoding"},
		"null for a number":           {sub(stop, `"uid":1000`, `"uid":null`), ErrMalformed, "not in the encoding"},
		"a number written otherwise":  {sub(stop, `"uid":1000`, `"uid":1e3`), ErrMalformed, "decode record"},
		"null for a list":             {sub(command, `"errors":[]`, `"errors":null`), ErrMalformed, "command.errors: the list is null"},
		"null for a nested list":      {sub(command, `"xattrs":["user.origin"]`, `"xattrs":null`), ErrMalformed, "command.diff.entries[3].xattrs: the list is null"},
		"a time with an offset":       {sub(stop, `"time":"2026-11-18T09:38:00Z"`, `"time":"2026-11-18T10:38:00+01:00"`), ErrMalformed, "time: the time is not in UTC"},
		"a time with a zero offset":   {sub(stop, `"time":"2026-11-18T09:38:00Z"`, `"time":"2026-11-18T09:38:00+00:00"`), ErrMalformed, "not in the encoding"},
		"an escaped character":        {sub(stop, `"reason":"requested"`, `"reason":"`+backslash+`u0072equested"`), ErrMalformed, "not in the encoding"},
		"bytes that are not UTF-8":    {sub(stop, `"kernel":"Linux`, "\"kernel\":\"\xff"), ErrMalformed, "not valid UTF-8"},
		"another policy, same hash":   {sub(command, vectorPolicy, otherPolicy), ErrMalformed, "command.policy_sha256: the policy in the record hashes to " + hexSHA256([]byte(otherPolicy))},
		"the policy with other bytes": {sub(command, `"policy":{"version":2,`, `"policy":{"version":2.0,`), ErrMalformed, "policy_sha256"},
		"a null policy":               {sub(command, `"policy":`+vectorPolicy, `"policy":null`), ErrMalformed, "command.policy: a command record embeds its policy"},
		"two blocks":                  {sub(stop, `"stop":{`, `"restore":{"to":{"kind":"image","snapshot":""}},"stop":{`), ErrMalformed, `restore: a "stop" record holds the block of another kind`},
		"the block of another kind":   {sub(stop, `"kind":"stop"`, `"kind":"restore"`), ErrMalformed, `restore: the block of a "restore" record is missing`},
		"not JSON":                    {[]byte(`nope`), ErrMalformed, "decode receipt"},
		"a JSON list":                 {[]byte(`[]`), ErrMalformed, "decode receipt"},
		"nothing":                     {nil, ErrMalformed, "decode receipt"},
	} {
		_, err := VerifyRecord(signPayload(t, c.payload), vectorPub())
		if !errors.Is(err, c.want) || !strings.Contains(err.Error(), c.text) {
			t.Errorf("%s: err = %v\n\twant %v mentioning %q", name, err, c.want, c.text)
		}
	}

	// The unmodified payloads verify through the same path, so the cases
	// above fail for the reason they name.
	for _, p := range [][]byte{stop, command} {
		if _, err := VerifyRecord(signPayload(t, p), vectorPub()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := DecodeV2(stop); err != nil {
		t.Fatal(err)
	}
}

// TestV2PolicyIsInTheEncoding: the policy of a record is held to the encoding
// of the rest of the payload, although nothing knows its keys. Every payload
// here is signed and carries the hash of the policy it holds.
func TestV2PolicyIsInTheEncoding(t *testing.T) {
	command, err := EncodeV2(vectorRecords(t)[0])
	if err != nil {
		t.Fatal(err)
	}
	withPolicy := func(policy string) []byte {
		p := bytes.Replace(command, []byte(vectorPolicy), []byte(policy), 1)
		return bytes.Replace(p, []byte(hexSHA256([]byte(vectorPolicy))), []byte(hexSHA256([]byte(policy))), 1)
	}
	for name, c := range map[string]struct{ policy, text string }{
		"a key twice":                   {`{"a":1,"a":2}`, "duplicate"},
		"a key twice, nested":           {`{"a":[{"b":1,"c":0,"b":2}]}`, "duplicate"},
		"a key twice, once escaped":     {`{"a":1,"\u0061":2}`, "duplicate"},
		"a letter written as an escape": {`{"a":"\u0061"}`, "at its byte 6"},
		"an escaped slash":              {`{"a":"\/"}`, "at its byte 6"},
		"an escape in upper case":       {`{"a":"\u003C"}`, "at its byte 11"},
		"a short escape written long":   {`{"a":"\u000a"}`, "at its byte 7"},
		"half of a surrogate pair":      {`{"a":"\ud800"}`, "surrogate"},
	} {
		_, err := VerifyRecord(signPayload(t, withPolicy(c.policy)), vectorPub())
		if !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), "command.policy: ") || !strings.Contains(err.Error(), c.text) {
			t.Errorf("%s: err = %v\n\twant a refusal of command.policy mentioning %q", name, err, c.text)
		}
	}

	// The key that is given twice is not quoted in full in the error.
	long := strconv.Quote(strings.Repeat("k", 1<<20))
	_, err = VerifyRecord(signPayload(t, withPolicy("{"+long+":1,"+long+":2}")), vectorPub())
	if !errors.Is(err, ErrMalformed) {
		t.Errorf("a key of 1 MiB twice: it was accepted")
	} else if len(err.Error()) > 1024 {
		t.Errorf("a key of 1 MiB twice: the error is %d bytes long", len(err.Error()))
	}

	// What a policy holds is not looked at: keys that no build knows, in any
	// order, and numbers in any form.
	for _, policy := range []string{`{}`, `{"z":1,"a":{"z":1}}`, `{"a":1.50,"b":1e3,"c":-0,"d":123456789012345678901234567890}`} {
		v, err := VerifyRecord(signPayload(t, withPolicy(policy)), vectorPub())
		if err != nil || string(v.V2.Command.Policy) != policy {
			t.Errorf("the policy %s: %v", policy, err)
		}
	}

	// A policy is encoded by encoding/json, which must write every character
	// as this check wants it, in a key and in a value.
	var every strings.Builder
	for r := range rune(utf8.MaxRune + 1) {
		if utf8.ValidRune(r) {
			every.WriteRune(r)
		}
	}
	policy, err := json.Marshal(map[string]string{every.String(): every.String()})
	if err != nil {
		t.Fatal(err)
	}
	if err := checkPolicyEncoding(policy); err != nil {
		t.Errorf("a policy that holds every character: %v", err)
	}
}

// TestV1PolicyHashIsCheckedOnTheSignedBytes: a v1 receipt is refused when
// its policy does not hash to what it says, and accepted whatever keys its
// policy has or lacks, because nothing decodes the policy to check it.
func TestV1PolicyHashIsCheckedOnTheSignedBytes(t *testing.T) {
	payload := readV1(t, "failed.payload.json")
	r, err := DecodeV1(payload)
	if err != nil {
		t.Fatal(err)
	}
	withPolicy := func(policy, hash string) []byte {
		p := bytes.Replace(payload, append([]byte(`"policy":`), r.Policy...), []byte(`"policy":`+policy), 1)
		p = bytes.Replace(p, []byte(r.PolicySHA256), []byte(hash), 1)
		if bytes.Equal(p, payload) {
			t.Fatal("the case does not change the payload")
		}
		return p
	}
	// A policy that lacks every key this build knows, one with a key no
	// build knows, and one in an order no encoder here would write.
	for _, policy := range []string{`{}`, `{"network":{"mode":"none"}}`, `{"zz_added_later":true,"limits":{}}`, `{"syscalls":{"filter":"off"},"limits":{}}`} {
		v, err := VerifyRecord(signPayload(t, withPolicy(policy, PolicyHashV1([]byte(policy)))), vectorPub())
		if err != nil {
			t.Errorf("policy %s with its own hash: %v", policy, err)
			continue
		}
		if string(v.V1.Policy) != policy {
			t.Errorf("policy %s was read back as %s", policy, v.V1.Policy)
		}
	}
	// A policy with other bytes under the hash of the original one is
	// refused by both readers, even when it means the same.
	for _, policy := range []string{`{}`, strings.Replace(string(r.Policy), `{`, `{ `, 1)} {
		p := bytes.Replace(payload, append([]byte(`"policy":`), r.Policy...), []byte(`"policy":`+policy), 1)
		env := signPayload(t, p)
		if _, err := VerifyRecord(env, vectorPub()); !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), "policy") {
			t.Errorf("policy %q under another hash, VerifyRecord: %v", policy, err)
		}
		if _, err := Verify(env, vectorPub()); !errors.Is(err, ErrMalformed) {
			t.Errorf("policy %q under another hash, Verify: %v", policy, err)
		}
	}
}

// TestV1RecordingsVerifyThroughVerifyRecord: every committed v1 receipt
// verifies through the reader of both schemas, byte for byte.
func TestV1RecordingsVerifyThroughVerifyRecord(t *testing.T) {
	pub := v1Key(t)
	eachV1(t, func(t *testing.T, rec v1Recording, envelope, payload []byte) {
		v, err := VerifyRecord(envelope, pub)
		if err != nil {
			t.Fatal(err)
		}
		if v.Schema != SchemaV1 || v.V2 != nil || !bytes.Equal(v.Payload, payload) || v.PayloadSHA256 != rec.payloadSHA256 || v.KeyID != "e3fe53e2a733fc90" {
			t.Errorf("VerifyRecord returned schema %s, key %s, payload hash %s", v.Schema, v.KeyID, v.PayloadSHA256)
		}
		want, err := DecodeV1(payload)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(*v.V1, want) {
			t.Errorf("VerifyRecord decoded\n %+v\nwant\n %+v", *v.V1, want)
		}
		again, err := json.Marshal(*v.V1)
		if err != nil || !bytes.Equal(again, payload) {
			t.Errorf("the decoded receipt does not encode to the signed bytes (%v)", err)
		}
		// One signed byte changed.
		i := bytes.Index(envelope, []byte(`"payload": "`)) + len(`"payload": "`)
		tampered := bytes.Clone(envelope)
		tampered[i] ^= 1
		if _, err := VerifyRecord(tampered, pub); err == nil {
			t.Error("a recording with one payload byte changed verifies")
		}
	})
}
