package testhost

import (
	"bytes"
	"os"
	"reflect"
	"strings"
	"testing"
)

// TestRecordRoundTrip: what a script keeps in a file between two steps is
// the snapshot and the scope, whole.
func TestRecordRoundTrip(t *testing.T) {
	scope := fixture(t)
	fakeRunsc(t, scope)
	write(t, scope.Run, "sandmeter/sandmeter.sock", "")
	write(t, scope.Sys, "fs/cgroup/ci/job/cgroup.procs", "")
	scope.CgroupParents = []string{"ci"}
	scope.Binaries = []string{"/usr/bin/sandmeterd"}
	scope.RunscRoots = []string{scope.StateRoots[0]}

	rec := NewRecord(scope)
	if rec.Format != RecordFormat || rec.UID != os.Geteuid() {
		t.Errorf("record = format %q, uid %d", rec.Format, rec.UID)
	}
	// The scope of the record is the default one, extended.
	if got := strings.Join(rec.Scope.CgroupParents, ","); got != "sandmeter,sandmeter.slice,ci" {
		t.Errorf("cgroup parents = %s", got)
	}
	// The processes of the binaries and the sandboxes of the runtime
	// directories a scope names are looked for again by whoever compares.
	if got := strings.Join(rec.Scope.Binaries, ","); got != "/usr/bin/sandmeterd" {
		t.Errorf("binaries = %s", got)
	}
	if got := strings.Join(rec.Scope.RunscRoots, ","); got != scope.StateRoots[0] {
		t.Errorf("runsc roots = %s", got)
	}
	// Scopes are appended to one another, in the order given.
	more := NewRecord(scope, Scope{Binaries: []string{"/opt/sandmeterd"}, RunscRoots: []string{"/run/runsc-2"}})
	if got := strings.Join(more.Scope.Binaries, ","); got != "/usr/bin/sandmeterd,/opt/sandmeterd" {
		t.Errorf("binaries of two scopes = %s", got)
	}
	if got := strings.Join(more.Scope.RunscRoots, ","); got != scope.StateRoots[0]+",/run/runsc-2" {
		t.Errorf("runsc roots of two scopes = %s", got)
	}
	var buf bytes.Buffer
	if err := rec.Write(&buf); err != nil {
		t.Fatal(err)
	}
	back, err := ReadRecord(&buf)
	if err != nil {
		t.Fatal(err)
	}
	// The pid a snapshot is taken for is the reader's own, never the
	// writer's: it is not kept.
	want := rec
	want.Scope.Self = 0
	if !reflect.DeepEqual(back, want) {
		t.Errorf("read back\n%+v\nwrote\n%+v", back, want)
	}
	// Every kind of state of a snapshot is a field of the file: a kind added
	// to Snapshot without a name here would be compared as empty.
	written := string(mustJSON(t, rec))
	if got, want := len(rec.Snapshot.kinds()), reflect.TypeOf(Snapshot{}).NumField(); got != want {
		t.Errorf("%d kinds of state are compared, and a snapshot has %d fields", got, want)
	}
	for i, n := 0, reflect.TypeOf(Snapshot{}).NumField(); i < n; i++ {
		f := reflect.TypeOf(Snapshot{}).Field(i)
		if tag := f.Tag.Get("json"); tag == "" || tag == "-" || !strings.Contains(written, `"`+tag+`":`) {
			t.Errorf("the field %s of a snapshot is not written", f.Name)
		}
	}

	diff, err := back.Diff(0)
	if err != nil || len(diff) != 0 {
		t.Errorf("an unchanged host: %v, %v", diff, err)
	}
	write(t, scope.Sys, "fs/cgroup/ci/job/leaf/cgroup.procs", "")
	diff, err = back.Diff(0)
	if err != nil || len(diff) != 1 || diff[0] != "+ cgroup: ci/job/leaf" {
		t.Errorf("after a change: %v, %v", diff, err)
	}

	back.UID++
	if _, err := back.Diff(0); err == nil || !strings.Contains(err.Error(), "as one user") {
		t.Errorf("a record of another user was compared: %v", err)
	}
}

func mustJSON(t *testing.T, r Record) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := r.Write(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
