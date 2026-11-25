package testhost

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"
)

// RecordFormat names the format of a Record.
const RecordFormat = "sandmeter.hoststate/v1"

// Record is a snapshot kept in a file between two steps of a script, with
// what the second step needs to make the same reading again: the scope, and
// the user who read. The command in cmd/hoststate writes and compares
// records, so that a job written in shell uses the definition of a clean
// host that the tests use.
type Record struct {
	// Format is RecordFormat.
	Format string `json:"format"`
	// UID is the effective user the snapshot was taken as. What root can
	// read of a host another user cannot, so a record is only ever compared
	// by the user who took it.
	UID int `json:"uid"`
	// Scope is where the snapshot looked, with its defaults filled in.
	Scope Scope `json:"scope"`
	// Snapshot is what was found.
	Snapshot Snapshot `json:"snapshot"`
}

// NewRecord reads the host in the default scope extended by the scopes
// given, as AssertClean does.
func NewRecord(more ...Scope) Record {
	scope := merge(more)
	return Record{Format: RecordFormat, UID: os.Geteuid(), Scope: scope, Snapshot: Take(scope)}
}

// Write writes the record as indented JSON.
func (r Record) Write(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// ReadRecord reads a record written by Write. It refuses anything else: a
// file of another format, or one with a field this build does not know,
// would be compared as if the kinds of state it lacks were clean.
func ReadRecord(r io.Reader) (Record, error) {
	var rec Record
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return Record{}, fmt.Errorf("not a host-state record: %w", err)
	}
	if rec.Format != RecordFormat {
		return Record{}, fmt.Errorf("not a host-state record of this build: format %q, want %q", rec.Format, RecordFormat)
	}
	if dec.More() {
		return Record{}, fmt.Errorf("not a host-state record: data after the record")
	}
	return rec, nil
}

// Diff reads the host again, in the scope of the record, and returns what
// differs from it, in the form of Snapshot.Diff. It waits up to the given
// time for a difference to go away by itself. It fails when the caller is
// not the user who took the record.
func (r Record) Diff(wait time.Duration) ([]string, error) {
	if uid := os.Geteuid(); uid != r.UID {
		return nil, fmt.Errorf("the snapshot was taken as uid %d and is compared as uid %d: the two do not read the same host, take and compare as one user", r.UID, uid)
	}
	scope := r.Scope
	scope.Self = 0
	return r.Snapshot.settled(scope.withDefaults(), wait), nil
}
