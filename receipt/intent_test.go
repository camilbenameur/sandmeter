package receipt

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
	"time"
)

func vectorIntent() IntentV2 {
	return IntentV2{
		Schema:       IntentSchemaV2,
		Chain:        ChainV2{Session: vectorSession, Seq: 3, PrevSHA256: strings.Repeat("ab", 32)},
		Time:         vectorTime.Add(20 * time.Second),
		Argv:         []string{"sh", "-c", "make test"},
		EnvNames:     []string{"HOME", "PATH"},
		Workdir:      "/workspace",
		PolicySHA256: hexSHA256([]byte(vectorPolicy)),
	}
}

func TestIntentReadsBack(t *testing.T) {
	in := vectorIntent()
	b, err := EncodeIntent(in)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"schema":"sandmeter.intent/v2","chain":{"session":"00112233445566778899aabbccddeeff","seq":3,"prev_sha256":"abababababababababababababababababababababababababababababababab"},"time":"2026-11-18T09:30:20Z","argv":["sh","-c","make test"],"env_names":["HOME","PATH"],"workdir":"/workspace","policy_sha256":"`
	if !strings.HasPrefix(string(b), want) || !bytes.HasSuffix(b, []byte("\"}\n")) || bytes.Count(b, []byte("\n")) != 1 {
		t.Fatalf("the intent is written as\n%s", b)
	}
	back, err := DecodeIntent(b)
	if err != nil || !reflect.DeepEqual(back, in) {
		t.Fatalf("read back %+v, %v", back, err)
	}

	// One form only: any zone, nil lists.
	other := in
	other.Time = in.Time.In(time.FixedZone("east", 3*3600))
	other.EnvNames = nil
	in.EnvNames = []string{}
	a, err := EncodeIntent(other)
	b2, err2 := EncodeIntent(in)
	if err != nil || err2 != nil || !bytes.Equal(a, b2) || !bytes.Contains(a, []byte(`"env_names":[]`)) || other.EnvNames != nil {
		t.Errorf("the same intent is written as\n%s\nand\n%s (%v, %v)", a, b2, err, err2)
	}
}

func TestIntentIsStrict(t *testing.T) {
	good, err := EncodeIntent(vectorIntent())
	if err != nil {
		t.Fatal(err)
	}
	sub := func(old, new string) []byte {
		t.Helper()
		if !bytes.Contains(good, []byte(old)) {
			t.Fatalf("the intent does not hold %s", old)
		}
		return bytes.Replace(good, []byte(old), []byte(new), 1)
	}
	for name, c := range map[string]struct {
		data []byte
		want string
	}{
		"an unknown member":   {sub(`{"schema"`, `{"reason":"x","schema"`), `unknown field "reason"`},
		"a missing member":    {sub(`"workdir":"/workspace",`, ``), "not the encoding of an intent"},
		"another schema":      {sub(`sandmeter.intent/v2`, `sandmeter.intent/v3`), `the schema is "sandmeter.intent/v3"`},
		"a record's schema":   {sub(`sandmeter.intent/v2`, SchemaV2), "the schema is"},
		"trailing data":       {sub("}\n", "}{}\n"), "trailing data"},
		"two newlines":        {sub("}\n", "}\n\n"), "not the encoding of an intent"},
		"no newline":          {bytes.TrimSuffix(good, []byte("\n")), "cut short"},
		"sequence 0":          {sub(`"seq":3`, `"seq":0`), "chain.seq"},
		"a session in a path": {sub(vectorSession, "../../../../etc/passwd/aaaaaaaaaaaa"), "chain.session"},
		"a null list":         {sub(`"argv":["sh","-c","make test"]`, `"argv":null`), "argv: the list is null"},
		"a time with offset":  {sub(`09:30:20Z`, `10:30:20+01:00`), "time: the time is not in UTC"},
		"a bad policy hash":   {sub(`"policy_sha256":"`, `"policy_sha256":"x`), "policy_sha256"},
		"empty":               {nil, "cut short"},
		"only a newline":      {[]byte("\n"), "decode intent"},
	} {
		if _, err := DecodeIntent(c.data); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want one mentioning %q", name, err, c.want)
		}
	}

	// A file that was cut anywhere is an error, never a shorter command.
	for n := 0; n < len(good); n++ {
		if in, err := DecodeIntent(good[:n]); err == nil {
			t.Fatalf("the first %d bytes of an intent were read as %+v", n, in)
		}
	}

	// What cannot be read back is not written.
	bad := vectorIntent()
	bad.Argv = []string{"printf", "\xff"}
	if _, err := EncodeIntent(bad); err == nil || !strings.Contains(err.Error(), "UTF-8") {
		t.Errorf("an argv that is not UTF-8: %v", err)
	}
	bad = vectorIntent()
	bad.Chain.Seq = 1
	if _, err := EncodeIntent(bad); err == nil || !strings.Contains(err.Error(), "chain.prev_sha256") {
		t.Errorf("a first record with a previous digest: %v", err)
	}
	bad = vectorIntent()
	bad.Schema = ""
	if _, err := EncodeIntent(bad); err == nil {
		t.Error("an intent without its schema was written")
	}
}

// TestInterruptedRecordFromIntent: the record that stands for a command
// nobody saw end takes the place the intent reserved and carries what the
// intent knew.
func TestInterruptedRecordFromIntent(t *testing.T) {
	in := vectorIntent()
	now := vectorTime.Add(5 * time.Minute).In(time.FixedZone("east", 3600))
	rec := NewInterrupted(in, strings.Repeat("0", 30)+"03", 1000, now, vectorHost())

	want := header(vectorSession, KindInterrupted, 3, 5*time.Minute)
	want.Chain.PrevSHA256 = in.Chain.PrevSHA256
	want.Interrupted = &InterruptedV2{Argv: in.Argv, EnvNames: in.EnvNames, Workdir: in.Workdir, PolicySHA256: in.PolicySHA256, IntentTime: in.Time}
	if !reflect.DeepEqual(rec, want) {
		t.Errorf("NewInterrupted:\n got  %+v %+v\n want %+v %+v", rec, rec.Interrupted, want, want.Interrupted)
	}
	env, err := SignRecord(rec, vectorKey())
	if err != nil {
		t.Fatal(err)
	}
	v, err := VerifyRecord(env, vectorPub())
	if err != nil || v.V2.Kind != KindInterrupted || v.V2.Chain != in.Chain {
		t.Fatalf("%+v, %v", v.V2, err)
	}

	// The record does not share its lists with the intent, and an intent
	// that holds no list gives empty lists, not null ones.
	rec.Interrupted.Argv[0] = "changed"
	if in.Argv[0] != "sh" {
		t.Error("the record shares its argv with the intent")
	}
	bare := NewInterrupted(IntentV2{Chain: in.Chain}, strings.Repeat("0", 30)+"03", 0, now, vectorHost())
	if bare.Interrupted.Argv == nil || bare.Interrupted.EnvNames == nil {
		t.Error("an intent without lists gives a record with null lists")
	}
}
