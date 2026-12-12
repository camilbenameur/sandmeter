package receipt

import (
	"reflect"
	"strings"
	"testing"
)

func TestVerifyChain(t *testing.T) {
	recs := vectorRecords(t)
	envs := signAll(t, recs, vectorKey())
	payloadHash := func(i int) string {
		p, err := EncodeV2(recs[i])
		if err != nil {
			t.Fatal(err)
		}
		return hexSHA256(p)
	}

	// The six records of the session: complete, and it says that one
	// command has no recorded end.
	rep, err := VerifyChain(envs, vectorPub())
	if err != nil {
		t.Fatal(err)
	}
	want := ChainReport{
		Status:      ChainComplete,
		Session:     vectorSession,
		Records:     6,
		HeadSeq:     6,
		HeadSHA256:  payloadHash(5),
		Interrupted: []InterruptedCommand{{Seq: 3, Argv: []string{"sh", "-c", "make test"}}},
		KeyID:       KeyID(vectorPub()),
	}
	if !reflect.DeepEqual(rep, want) {
		t.Errorf("the whole chain:\n got  %+v\n want %+v", rep, want)
	}
	if rep.Clean() {
		t.Error("a chain with an interrupted command is reported as clean")
	}
	if got := rep.WithOrigin(OriginExplicit); got.Origin != OriginExplicit || rep.Origin != "" {
		t.Error("WithOrigin changed its receiver or nothing")
	}

	// The short chain has no interrupted command: complete and clean.
	short := signAll(t, chainRecords(t), vectorKey())
	rep, err = VerifyChain(short, vectorPub())
	if err != nil || rep.Status != ChainComplete || !rep.Clean() || rep.Records != 3 || rep.Session != chainSession || rep.Reason != "" || rep.FirstBad != 0 {
		t.Errorf("the short chain: %+v, %v", rep, err)
	}

	// Without its stop record a chain is open, never complete: the tail may
	// be missing, and one record or five look the same.
	for n := 1; n < len(envs); n++ {
		rep, err := VerifyChain(envs[:n], vectorPub())
		if err != nil || rep.Status != ChainOpen || rep.Records != n || rep.HeadSeq != uint64(n) || rep.HeadSHA256 != payloadHash(n-1) || rep.FirstBad != 0 || !strings.Contains(rep.Reason, `not a "stop" record`) || rep.Clean() {
			t.Errorf("the first %d records: %+v, %v", n, rep, err)
		}
	}
}

func TestVerifyChainBroken(t *testing.T) {
	recs := vectorRecords(t)
	envs := signAll(t, recs, vectorKey())
	_, otherKey := newKey(t)
	other := signAll(t, chainRecords(t), vectorKey())

	pick := func(idx ...int) [][]byte {
		out := make([][]byte, len(idx))
		for i, j := range idx {
			out[i] = envs[j]
		}
		return out
	}

	// A record with the right sequence number and session, signed by the
	// right key, that is not the one the next record was chained to.
	forged := recs[1]
	forged.Snapshot = &SnapshotV2{Snapshot: strings.Repeat("6b", 16), Parent: DiffBaseV2{Kind: BaseImage}}
	forgedEnv, err := SignRecord(forged, vectorKey())
	if err != nil {
		t.Fatal(err)
	}
	// The second record signed again, unchanged, by another key.
	resigned, err := SignRecord(recs[1], otherKey)
	if err != nil {
		t.Fatal(err)
	}
	// A record after the stop, correctly linked to it.
	after := header(vectorSession, KindSnapshot, 7, 0)
	after.Snapshot = &SnapshotV2{Snapshot: strings.Repeat("7c", 16), Parent: DiffBaseV2{Kind: BaseImage}}
	stopPayload, _ := EncodeV2(recs[5])
	after.Chain.PrevSHA256 = hexSHA256(stopPayload)
	afterEnv, err := SignRecord(after, vectorKey())
	if err != nil {
		t.Fatal(err)
	}
	v1 := readV1(t, "success.json")

	for name, c := range map[string]struct {
		envs    [][]byte
		bad     uint64
		records int
		reason  string
	}{
		"nothing":                     {nil, 1, 0, "there is no record"},
		"the middle record dropped":   {pick(0, 1, 3, 4, 5), 3, 2, "the record with sequence number 3 is missing: its place holds number 4"},
		"the first record dropped":    {pick(1, 2, 3, 4, 5), 1, 0, "the record with sequence number 1 is missing"},
		"two records swapped":         {pick(0, 2, 1, 3, 4, 5), 2, 1, "the record with sequence number 2 is missing: its place holds number 3"},
		"a record twice":              {pick(0, 1, 1, 2, 3, 4, 5), 3, 2, "has sequence number 2: it is repeated or out of order"},
		"in reverse":                  {pick(5, 4, 3, 2, 1, 0), 1, 0, "the record with sequence number 1 is missing"},
		"a record replaced":           {[][]byte{envs[0], forgedEnv, envs[2]}, 3, 2, "the record with sequence number 3 does not follow the one before it"},
		"a record signed by another":  {[][]byte{envs[0], resigned, envs[2]}, 2, 1, "the record in position 2 does not verify: signature check failed"},
		"a record of another session": {[][]byte{envs[0], other[1], envs[2]}, 2, 1, "belongs to session " + chainSession + ", not " + vectorSession},
		"a record after the stop":     {append(pick(0, 1, 2, 3, 4, 5), afterEnv), 7, 6, "a record follows the one that stopped the session"},
		"a v1 receipt":                {[][]byte{v1}, 1, 0, "does not verify"},
		"not an envelope":             {[][]byte{envs[0], []byte("{}")}, 2, 1, "the record in position 2 does not verify"},
	} {
		rep, err := VerifyChain(c.envs, vectorPub())
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if rep.Status != ChainBroken || rep.FirstBad != c.bad || rep.Records != c.records || !strings.Contains(rep.Reason, c.reason) || rep.Clean() {
			t.Errorf("%s: %+v\n\twant broken at %d after %d records, because %q", name, rep, c.bad, c.records, c.reason)
		}
	}

	// A v1 receipt under its own key: it verifies, and has no chain.
	rep, err := VerifyChain([][]byte{v1}, v1Key(t))
	if err != nil || rep.Status != ChainBroken || rep.FirstBad != 1 || !strings.Contains(rep.Reason, "which has no chain") {
		t.Errorf("a v1 receipt as a chain: %+v, %v", rep, err)
	}
	// No key at all is a call that cannot be answered, not a broken chain.
	if rep, err := VerifyChain(envs, nil); err == nil {
		t.Errorf("a chain verified against no key: %+v", rep)
	}
	// The whole chain under another key: broken at its first record.
	otherPub, _ := newKey(t)
	rep, err = VerifyChain(envs, otherPub)
	if err != nil || rep.Status != ChainBroken || rep.FirstBad != 1 || rep.KeyID != KeyID(otherPub) {
		t.Errorf("a chain under another key: %+v, %v", rep, err)
	}
}

// TestVerifyChainMixedSessions interleaves two valid chains: every record
// verifies, and the result is still broken.
func TestVerifyChainMixedSessions(t *testing.T) {
	a := signAll(t, vectorRecords(t), vectorKey())
	b := signAll(t, chainRecords(t), vectorKey())
	rep, err := VerifyChain([][]byte{b[0], a[1], b[2]}, vectorPub())
	if err != nil || rep.Status != ChainBroken || rep.FirstBad != 2 || rep.Session != chainSession || !strings.Contains(rep.Reason, "belongs to session") {
		t.Errorf("%+v, %v", rep, err)
	}
}
