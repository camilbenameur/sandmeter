package receipt

import (
	"errors"
	"testing"
)

// TestCheckOrigin is the gate rule: a requirement is not met under a key
// that came with the records, unless the caller says so.
func TestCheckOrigin(t *testing.T) {
	for _, c := range []struct {
		origin KeyOrigin
		allow  bool
		ok     bool
	}{
		{OriginPinned, false, true},
		{OriginExplicit, false, true},
		{OriginUnpinned, false, false},
		{OriginUnpinned, true, true},
		{"", false, false},
		{"", true, true},
		{"trusted", false, false},
		{"trusted", true, false},
		{"Pinned", false, false},
	} {
		err := CheckOrigin(c.origin, c.allow)
		if (err == nil) != c.ok {
			t.Errorf("CheckOrigin(%q, %v) = %v", c.origin, c.allow, err)
		}
		if err != nil && !errors.Is(err, ErrUnpinned) {
			t.Errorf("CheckOrigin(%q, %v) = %v, want an ErrUnpinned", c.origin, c.allow, err)
		}
	}
	if OriginPinned != "pinned" || OriginExplicit != "explicit" || OriginUnpinned != "unpinned" {
		t.Error("the origins changed their names")
	}

	// A verification result carries the origin the caller states, and
	// without one it does not pass a gate.
	env, err := SignRecord(vectorRecords(t)[5], vectorKey())
	if err != nil {
		t.Fatal(err)
	}
	v, err := VerifyRecord(env, vectorPub())
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckOrigin(v.Origin, false); !errors.Is(err, ErrUnpinned) {
		t.Errorf("a result without an origin passes the gate: %v", err)
	}
	if err := CheckOrigin(v.WithOrigin(OriginPinned).Origin, false); err != nil {
		t.Errorf("a result under a pinned key: %v", err)
	}
}
