package differ

import (
	"reflect"
	"testing"

	"github.com/camilbenameur/sandmeter/receipt"
)

func TestStamp(t *testing.T) {
	file := func(path, sum string, mode uint32, seq uint64) receipt.DiffEntryV2 {
		return receipt.DiffEntryV2{Path: path, Op: receipt.OpAdd, Type: receipt.TypeFile, Mode: mode, Nlink: 1, Xattrs: []string{}, Size: 3, SHA256: sum, SinceSeq: seq}
	}
	previous := []receipt.DiffEntryV2{
		file("a", "11", 0o644, 2),
		file("b", "22", 0o644, 3),
		file("c", "33", 0o644, 3),
		{Path: "d", Op: receipt.OpDelete, Type: receipt.TypeFile, Xattrs: []string{}, SinceSeq: 4},
		// The same text as a name that is not escaped is another name.
		{Path: `"e"`, PathEscaped: true, Op: receipt.OpAdd, Type: receipt.TypeDir, Xattrs: []string{}, SinceSeq: 4},
	}
	current := []receipt.DiffEntryV2{
		file("a", "11", 0o644, 0), // unchanged
		file("b", "99", 0o644, 0), // other content
		file("c", "33", 0o600, 0), // other mode
		{Path: "d", Op: receipt.OpAdd, Type: receipt.TypeFile, Nlink: 1, Xattrs: []string{}, Size: 3, SHA256: "44"}, // other operation
		{Path: `"e"`, Op: receipt.OpAdd, Type: receipt.TypeDir, Xattrs: []string{}},                                 // other name
		file("f", "55", 0o644, 0), // new
	}
	snapshot := append([]receipt.DiffEntryV2(nil), current...)

	got := Stamp(previous, current, 7)
	want := map[string]uint64{"a": 2, "b": 7, "c": 7, "d": 7, `"e"`: 7, "f": 7}
	if len(got) != len(current) {
		t.Fatalf("Stamp returned %d entries for %d", len(got), len(current))
	}
	for i, e := range got {
		if e.SinceSeq != want[e.Path] {
			t.Errorf("%s: since_seq = %d, want %d", e.Path, e.SinceSeq, want[e.Path])
		}
		e.SinceSeq = current[i].SinceSeq
		if !reflect.DeepEqual(e, current[i]) {
			t.Errorf("%s: Stamp changed more than the sequence number:\n got %+v\nwant %+v", e.Path, e, current[i])
		}
	}
	if !reflect.DeepEqual(current, snapshot) {
		t.Error("Stamp changed the list it was given")
	}

	// Without a previous diff every entry belongs to the record being built.
	for _, e := range Stamp(nil, current, 9) {
		if e.SinceSeq != 9 {
			t.Errorf("%s: since_seq = %d with no previous diff, want 9", e.Path, e.SinceSeq)
		}
	}
	if got := Stamp(previous, nil, 9); got == nil || len(got) != 0 {
		t.Errorf("Stamp of an empty list = %#v, want an empty list that is not nil", got)
	}

	// An entry that stays as it is over several records keeps its first
	// sequence number each time.
	again := Stamp(got, current, 8)
	if again[0].SinceSeq != 2 {
		t.Errorf("a: since_seq = %d after a second stamping, want 2", again[0].SinceSeq)
	}
}

// TestStampComparesEveryField changes one field of an entry at a time, by
// reflection, and expects each change to cost the entry its old sequence
// number. An entry type with a field that sameButSeq does not compare
// fails here.
func TestStampComparesEveryField(t *testing.T) {
	base := receipt.DiffEntryV2{Path: "p", Op: receipt.OpAdd, Type: receipt.TypeFile, Xattrs: []string{"user.a"}, SinceSeq: 1}
	typ := reflect.TypeOf(base)
	for i := range typ.NumField() {
		field := typ.Field(i)
		changed := base
		v := reflect.ValueOf(&changed).Elem().Field(i)
		switch v.Kind() {
		case reflect.String:
			v.SetString(v.String() + "x")
		case reflect.Bool:
			v.SetBool(!v.Bool())
		case reflect.Uint32, reflect.Uint64:
			v.SetUint(v.Uint() + 1)
		case reflect.Int64:
			v.SetInt(v.Int() + 1)
		case reflect.Slice:
			v.Set(reflect.ValueOf([]string{"user.b"}))
		default:
			t.Fatalf("field %s has kind %s, which this test cannot change: extend it", field.Name, v.Kind())
		}
		same := sameButSeq(base, changed)
		if field.Name == "SinceSeq" {
			if !same {
				t.Error("two entries that differ in SinceSeq only are not the same entry")
			}
			continue
		}
		if same {
			t.Errorf("a change of %s goes unnoticed", field.Name)
		}
	}
}
