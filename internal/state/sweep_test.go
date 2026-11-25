//go:build linux

package state

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/ids"
)

// journal records, in order, what a sweep did through its two hooks.
type journal struct {
	events []string
	// failReclaim and failReport make the hooks fail for a session.
	failReclaim, failReport map[ids.ID]error
	orphans                 []Orphan
}

func (j *journal) Reclaim(_ context.Context, id ids.ID) error {
	j.events = append(j.events, "reclaim "+id.String())
	return j.failReclaim[id]
}

func (j *journal) report(o Orphan) error {
	j.events = append(j.events, "report "+o.ID.String())
	j.orphans = append(j.orphans, o)
	return j.failReport[o.ID]
}

func (j *journal) options(keep time.Duration) SweepOptions {
	return SweepOptions{Cgroups: j, OnOrphan: j.report, RemoveOlderThan: keep}
}

// entry returns the report entry of a name.
func entry(t *testing.T, rep SweepReport, name string) SweepEntry {
	t.Helper()
	for _, e := range rep.Entries {
		if e.Name == name {
			return e
		}
	}
	t.Fatalf("the report has no entry %q: %+v", name, rep.Entries)
	return SweepEntry{}
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// orphan creates a session and lets go of it, as an owner that died does.
func orphan(t *testing.T, r *Registry, owner uint32) *Session {
	t.Helper()
	s := newSession(t, r, owner)
	fill(t, s.Dir())
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	return s
}

// TestSweepSortsLiveOrphanAndForeign: a session with an owner is left alone,
// one without is reclaimed in the order cgroups, report, directory, and
// anything else in the state directory is listed and never touched.
func TestSweepSortsLiveOrphanAndForeign(t *testing.T) {
	r := openRegistry(t)
	live := newSession(t, r, 1000)
	fill(t, live.Dir())
	dead := orphan(t, r, 1001)
	killed := startHolder(t, r.Root(), true, 1002)
	killed.kill()
	other := startHolder(t, r.Root(), false, 1003)

	// What is not a session: a file, a directory under another name, a file
	// and a link named like sessions.
	root := r.Root()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "precious"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	fileID, linkID := strings.Repeat("0a", 16), strings.Repeat("0b", 16)
	if err := os.WriteFile(filepath.Join(root, "notes.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "lost+found", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, fileID), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, linkID)); err != nil {
		t.Fatal(err)
	}

	j := &journal{}
	rep, err := r.Sweep(context.Background(), j.options(0))
	if err != nil {
		t.Fatal(err)
	}

	var names []string
	for _, e := range rep.Entries {
		names = append(names, e.Name)
	}
	want := []string{fileID, linkID, live.ID().String(), dead.ID().String(), killed.ids[0].String(), other.ids[0].String(), "lost+found", "notes.txt"}
	slices.Sort(want)
	if !slices.Equal(names, want) {
		t.Errorf("the report lists %v, want %v", names, want)
	}
	for _, name := range []string{fileID, linkID, "lost+found", "notes.txt"} {
		e := entry(t, rep, name)
		if e.Kind != EntryForeign || e.Removed || e.Err != "" {
			t.Errorf("%s: %+v, want a foreign entry that was left alone", name, e)
		}
		if !exists(filepath.Join(root, name)) {
			t.Errorf("%s was removed", name)
		}
	}
	if !exists(filepath.Join(outside, "precious")) {
		t.Error("the sweep followed a link named like a session")
	}
	for _, s := range []struct {
		id    ids.ID
		owner uint32
	}{{live.ID(), 1000}, {other.ids[0], 1003}} {
		e := entry(t, rep, s.id.String())
		if e.Kind != EntryLive || e.ID != s.id || !e.OwnerKnown || e.Owner != s.owner || e.Removed || e.CgroupsReclaimed {
			t.Errorf("a session whose owner lives: %+v", e)
		}
		if !exists(filepath.Join(root, s.id.String(), "rw")) && s.id == live.ID() {
			t.Error("the directory of a live session was touched")
		}
	}
	for _, s := range []struct {
		id    ids.ID
		owner uint32
	}{{dead.ID(), 1001}, {killed.ids[0], 1002}} {
		e := entry(t, rep, s.id.String())
		if e.Kind != EntryOrphan || !e.OwnerKnown || e.Owner != s.owner || !e.CgroupsReclaimed || !e.Reported || !e.Removed || e.Kept != "" || e.Err != "" {
			t.Errorf("a session whose owner is gone: %+v", e)
		}
		if exists(filepath.Join(root, s.id.String())) {
			t.Errorf("the directory of orphan %s is still there", s.id)
		}
	}
	// Each orphan: its cgroups first, then the report. Nothing for anybody
	// else.
	var wantEvents []string
	for _, id := range []string{dead.ID().String(), killed.ids[0].String()} {
		wantEvents = append(wantEvents, "reclaim "+id+" report "+id)
	}
	slices.Sort(wantEvents)
	if got := strings.Join(j.events, " "); got != strings.Join(wantEvents, " ") {
		t.Errorf("the sweep did %q, want %q", got, strings.Join(wantEvents, " "))
	}
	for _, o := range j.orphans {
		if !o.OwnerKnown || o.Dir != filepath.Join(root, o.ID.String()) || o.Created.IsZero() {
			t.Errorf("the orphan handed to the hook: %+v", o)
		}
	}

	// Nothing left to do.
	j.events = nil
	if _, err := r.Sweep(context.Background(), j.options(0)); err != nil || len(j.events) != 0 {
		t.Errorf("a second sweep did %v, %v", j.events, err)
	}
}

// TestSweepKeepsAnOrphanForItsRetention: the directory stays until the stamp
// is old enough, and the owner of the hook hears of the orphan once.
func TestSweepKeepsAnOrphanForItsRetention(t *testing.T) {
	r := openRegistry(t)
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return now }
	s := orphan(t, r, 1000)
	name := s.ID().String()
	j := &journal{}

	rep, err := r.Sweep(context.Background(), j.options(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	e := entry(t, rep, name)
	if e.Kind != EntryOrphan || !e.Reported || !e.OrphanedAt.Equal(now) || e.Removed || !strings.Contains(e.Kept, "kept for 1h") {
		t.Errorf("first sweep: %+v", e)
	}
	if !exists(filepath.Join(s.Dir(), "rw")) {
		t.Fatal("the directory was removed before its retention was over")
	}
	first := now

	now = now.Add(30 * time.Minute)
	rep, err = r.Sweep(context.Background(), j.options(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if e := entry(t, rep, name); e.Removed || !e.Reported || !e.OrphanedAt.Equal(first) || !strings.Contains(e.Kept, "30m") {
		t.Errorf("after half the retention: %+v", e)
	}

	// A sweep that keeps orphans for good keeps this one too.
	now = now.Add(24 * time.Hour)
	rep, err = r.Sweep(context.Background(), j.options(-1))
	if err != nil {
		t.Fatal(err)
	}
	if e := entry(t, rep, name); e.Removed || e.Kept == "" {
		t.Errorf("with a negative retention: %+v", e)
	}
	if !exists(s.Dir()) {
		t.Fatal("a sweep that keeps orphans removed one")
	}

	rep, err = r.Sweep(context.Background(), j.options(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if e := entry(t, rep, name); !e.Removed || e.Kept != "" {
		t.Errorf("after the retention: %+v", e)
	}
	if exists(s.Dir()) {
		t.Error("the directory is still there after its retention")
	}
	if n := strings.Count(strings.Join(j.events, " "), "report "); n != 1 {
		t.Errorf("the orphan was reported %d times over four sweeps, want once: %v", n, j.events)
	}
	if n := strings.Count(strings.Join(j.events, " "), "reclaim "); n != 4 {
		t.Errorf("the cgroups were reclaimed in %d of four sweeps: a process could have been left by the first", n)
	}
}

// TestSweepKeepsWhatItCouldNotFinish: when the cgroups cannot be reclaimed
// nobody is told and nothing is removed; when the report fails nothing is
// removed and the next sweep reports again. The failure of one session does
// not stop the others.
func TestSweepKeepsWhatItCouldNotFinish(t *testing.T) {
	r := openRegistry(t)
	stuck, unreported, fine := orphan(t, r, 1000), orphan(t, r, 1000), orphan(t, r, 1000)
	errCgroup, errSign := errors.New("the group is still populated"), errors.New("the signing key is not readable")
	j := &journal{
		failReclaim: map[ids.ID]error{stuck.ID(): errCgroup},
		failReport:  map[ids.ID]error{unreported.ID(): errSign},
	}
	rep, err := r.Sweep(context.Background(), j.options(0))
	if !errors.Is(err, errCgroup) || !errors.Is(err, errSign) {
		t.Fatalf("error %v, want both failures", err)
	}
	for _, id := range []ids.ID{stuck.ID(), unreported.ID()} {
		if !strings.Contains(err.Error(), id.String()) {
			t.Errorf("the error %q does not name session %s", err, id)
		}
	}

	e := entry(t, rep, stuck.ID().String())
	if e.CgroupsReclaimed || e.Reported || e.Removed || e.Kept == "" || !strings.Contains(e.Err, errCgroup.Error()) {
		t.Errorf("a session whose cgroups could not be reclaimed: %+v", e)
	}
	if slices.Contains(j.events, "report "+stuck.ID().String()) {
		t.Error("an orphan was reported while its processes could still be running")
	}
	e = entry(t, rep, unreported.ID().String())
	if !e.CgroupsReclaimed || e.Reported || e.Removed || e.Kept == "" || !strings.Contains(e.Err, errSign.Error()) {
		t.Errorf("a session that could not be reported: %+v", e)
	}
	if e := entry(t, rep, fine.ID().String()); !e.Removed || e.Err != "" {
		t.Errorf("the session beside the two that failed: %+v", e)
	}
	for _, s := range []*Session{stuck, unreported} {
		if !exists(filepath.Join(s.Dir(), "rw")) || exists(filepath.Join(s.Dir(), stampFile)) {
			t.Errorf("session %s was touched: its directory is kept as it was until the sweep can finish", s.ID())
		}
	}

	// Both recover: the next sweep finishes them, and reports the second
	// one again.
	j.failReclaim, j.failReport, j.events = nil, nil, nil
	rep, err = r.Sweep(context.Background(), j.options(0))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []*Session{stuck, unreported} {
		if e := entry(t, rep, s.ID().String()); !e.Removed || !e.Reported {
			t.Errorf("session %s after the recovery: %+v", s.ID(), e)
		}
		if !slices.Contains(j.events, "report "+s.ID().String()) {
			t.Errorf("session %s was not reported", s.ID())
		}
	}
}

// TestSweepDryRunChangesNothing: the report says what a sweep would do, and
// the state directory, the cgroups and the hook are left alone.
func TestSweepDryRunChangesNothing(t *testing.T) {
	r := openRegistry(t)
	live := newSession(t, r, 1000)
	dead := orphan(t, r, 1001)
	// What a creation or a removal that was cut short leaves: a directory
	// with no lock file.
	bare := strings.Repeat("0c", 16)
	if err := os.Mkdir(filepath.Join(r.Root(), bare), 0o700); err != nil {
		t.Fatal(err)
	}
	before := snapshotTree(t, r.Root())

	j := &journal{}
	opts := j.options(0)
	opts.DryRun = true
	rep, err := r.Sweep(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(j.events) != 0 {
		t.Errorf("a dry run called the hooks: %v", j.events)
	}
	if after := snapshotTree(t, r.Root()); !slices.Equal(before, after) {
		t.Errorf("a dry run changed the state directory:\nbefore %v\nafter  %v", before, after)
	}
	if e := entry(t, rep, live.ID().String()); e.Kind != EntryLive {
		t.Errorf("the live session: %+v", e)
	}
	for _, name := range []string{dead.ID().String(), bare} {
		if e := entry(t, rep, name); e.Kind != EntryOrphan || !e.CgroupsReclaimed || !e.Reported || !e.Removed {
			t.Errorf("%s: %+v, want what a real sweep would do: reclaim, report, remove", name, e)
		}
	}
	opts.RemoveOlderThan = time.Hour
	rep, err = r.Sweep(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if e := entry(t, rep, dead.ID().String()); e.Removed || e.Kept == "" {
		t.Errorf("a dry run with a retention: %+v", e)
	}

	// The real sweep then does it, the bare directory included: it has no
	// owner record, and the hook is told so.
	rep, err = r.Sweep(context.Background(), j.options(0))
	if err != nil {
		t.Fatal(err)
	}
	if e := entry(t, rep, bare); !e.Removed || e.OwnerKnown {
		t.Errorf("the directory without a lock file: %+v", e)
	}
	for _, o := range j.orphans {
		if o.ID.String() == bare && (o.OwnerKnown || o.Owner != 0) {
			t.Errorf("the orphan without an owner record: %+v", o)
		}
	}
	if exists(filepath.Join(r.Root(), bare)) || exists(dead.Dir()) || !exists(live.Dir()) {
		t.Error("the real sweep did not remove the two orphans, or removed the live session")
	}
}

// snapshotTree lists every path under root with its mode and size.
func snapshotTree(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	err := filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		out = append(out, p+" "+fi.Mode().String()+" "+fi.ModTime().String())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSweepWithoutHooksAndWithAnEndedContext(t *testing.T) {
	r := openRegistry(t)
	a, b := orphan(t, r, 1000), orphan(t, r, 1000)

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	rep, err := r.Sweep(cancelled, SweepOptions{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("with an ended context: %v", err)
	}
	for _, s := range []*Session{a, b} {
		if e := entry(t, rep, s.ID().String()); e.Kind != EntryOrphan || e.Removed || e.Kept == "" {
			t.Errorf("an orphan the sweep did not get to: %+v", e)
		}
		if !exists(filepath.Join(s.Dir(), "rw")) {
			t.Error("a sweep whose context had ended removed something")
		}
	}

	// No cgroups to reclaim and nobody to tell: the directories go.
	rep, err = r.Sweep(context.Background(), SweepOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []*Session{a, b} {
		if e := entry(t, rep, s.ID().String()); !e.Removed || e.CgroupsReclaimed || !e.Reported {
			t.Errorf("an orphan swept without hooks: %+v", e)
		}
	}
	entries, err := os.ReadDir(r.Root())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Errorf("the state directory holds %d entries after the sweep, want the format file and the lock", len(entries))
	}
}
