//go:build linux

package state

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/ids"
	"github.com/camilbenameur/sandmeter/internal/layout"
)

// The helper process of these tests is the test binary itself, started with
// helperEnv set to the state directory: it creates one session for each uid
// listed in helperOwners, takes the busy lock of each when helperBusy is
// set, prints the identifiers, one per line, then "ready", and waits for its
// standard input to be closed. It never removes anything: it stands for an
// owner that may die at any time.
const (
	helperEnv    = "SANDMETER_STATE_TEST_ROOT"
	helperOwners = "SANDMETER_STATE_TEST_OWNERS"
	helperBusy   = "SANDMETER_STATE_TEST_BUSY"
)

func TestMain(m *testing.M) {
	if root := os.Getenv(helperEnv); root != "" {
		os.Exit(holdSessions(root))
	}
	os.Exit(runTests(m))
}

func holdSessions(root string) int {
	r, err := Open(root, Options{})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	for _, f := range strings.Split(os.Getenv(helperOwners), ",") {
		uid, err := strconv.ParseUint(f, 10, 32)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		s, err := r.Create(CreateOptions{Owner: uint32(uid)})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if os.Getenv(helperBusy) != "" {
			if _, err := s.Busy(); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
		}
		fmt.Println(s.ID())
	}
	fmt.Println("ready")
	_, _ = io.Copy(io.Discard, os.Stdin)
	return 0
}

// holder is a running helper process and the sessions it holds.
type holder struct {
	cmd   *exec.Cmd
	stdin io.Closer
	ids   []ids.ID
}

// startHolder starts a helper that holds one session per owner, with its
// busy lock when busy is set, and waits until it holds them.
func startHolder(t *testing.T, root string, busy bool, owners ...uint32) *holder {
	t.Helper()
	var list []string
	for _, o := range owners {
		list = append(list, strconv.FormatUint(uint64(o), 10))
	}
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), helperEnv+"="+root, helperOwners+"="+strings.Join(list, ","))
	if busy {
		cmd.Env = append(cmd.Env, helperBusy+"=1")
	}
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	h := &holder{cmd: cmd, stdin: stdin}
	t.Cleanup(h.kill)
	sc := bufio.NewScanner(stdout)
	for sc.Scan() {
		if sc.Text() == "ready" {
			if len(h.ids) != len(owners) {
				t.Fatalf("the helper holds %d sessions, want %d", len(h.ids), len(owners))
			}
			return h
		}
		id, err := ids.Parse(sc.Text())
		if err != nil {
			t.Fatalf("the helper printed %q: %v", sc.Text(), err)
		}
		h.ids = append(h.ids, id)
	}
	t.Fatalf("the helper ended before it was ready: %v", sc.Err())
	return nil
}

// kill ends the helper as the death of an owner does: without a chance to
// release anything itself.
func (h *holder) kill() {
	if h.cmd.ProcessState != nil {
		return
	}
	_ = h.cmd.Process.Kill()
	_ = h.cmd.Wait()
	h.stdin.Close()
}

func openRegistry(t *testing.T) *Registry {
	t.Helper()
	r, err := Open(filepath.Join(t.TempDir(), "state"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

func newSession(t *testing.T, r *Registry, owner uint32) *Session {
	t.Helper()
	s, err := r.Create(CreateOptions{Owner: owner})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func modeOf(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode()
}

func underUmask(t *testing.T, mask int) {
	t.Helper()
	old := unix.Umask(mask)
	t.Cleanup(func() { unix.Umask(old) })
}

func TestOpenCreatesTheStore(t *testing.T) {
	for _, mask := range []int{0, 0o022, 0o077} {
		underUmask(t, mask)
		root := filepath.Join(t.TempDir(), "state")
		r, err := Open(root, Options{})
		if err != nil {
			t.Fatal(err)
		}
		if r.Root() != root {
			t.Errorf("Root() = %q", r.Root())
		}
		if m := modeOf(t, root); m != os.ModeDir|0o700 {
			t.Errorf("under umask %03o the state directory has mode %v, want drwx------", mask, m)
		}
		if b, err := os.ReadFile(filepath.Join(root, layout.FormatFile)); err != nil || string(b) != "state 1\n" {
			t.Errorf("format file: %q, %v", b, err)
		}
		if m := modeOf(t, filepath.Join(root, registryLockFile)); !m.IsRegular() || m.Perm()&0o077 != 0 {
			t.Errorf("the registry lock has mode %v, want a file closed to others", m)
		}
		r.Close()
		// A store that exists is opened as it is.
		r, err = Open(root, Options{})
		if err != nil {
			t.Fatalf("open the same directory again: %v", err)
		}
		r.Close()
	}
}

// TestOpenRefusesWhatIsNotAStore: a directory that is not sandmeter's is
// refused and left exactly as it was, its mode included.
func TestOpenRefusesWhatIsNotAStore(t *testing.T) {
	base := t.TempDir()
	untouched := func(path string, mode os.FileMode, names ...string) {
		t.Helper()
		if m := modeOf(t, path); m != mode {
			t.Errorf("the mode of %s changed to %v, want %v", path, m, mode)
		}
		entries, err := os.ReadDir(path)
		if err != nil {
			return // not a directory
		}
		var got []string
		for _, e := range entries {
			got = append(got, e.Name())
		}
		if strings.Join(got, ",") != strings.Join(names, ",") {
			t.Errorf("%s now holds %v, want %v", path, got, names)
		}
	}

	// A shared directory with other people's files, open to everybody.
	shared := filepath.Join(base, "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shared, "somebody-elses"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, os.ModeSticky|0o777); err != nil {
		t.Fatal(err)
	}
	_, err := Open(shared, Options{})
	if !errors.Is(err, layout.ErrUnknownContent) {
		t.Errorf("a directory with foreign files: %v, want an error that wraps ErrUnknownContent", err)
	}
	if err != nil && !strings.Contains(err.Error(), "1777") {
		t.Errorf("the error %q does not give the mode of the directory", err)
	}
	untouched(shared, os.ModeDir|os.ModeSticky|0o777, "somebody-elses")

	// A link, even to a directory that would do.
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(link, Options{}); err == nil {
		t.Error("a symbolic link was accepted as the state directory")
	}
	untouched(target, os.ModeDir|0o755)

	// A file.
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(file, Options{}); err == nil {
		t.Error("a regular file was accepted as the state directory")
	}

	// A store of a newer sandmeter.
	newer := filepath.Join(base, "newer")
	if err := os.Mkdir(newer, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(newer, layout.FormatFile), []byte("state 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(newer, Options{}); !errors.Is(err, layout.ErrNewerFormat) {
		t.Errorf("a store of a newer format: %v, want an error that wraps ErrNewerFormat", err)
	}
	untouched(newer, os.ModeDir|0o700, layout.FormatFile)

	// Another store's directory.
	images := filepath.Join(base, "images")
	if err := os.Mkdir(images, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(images, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(images, layout.FormatFile), []byte("images 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(images, Options{}); err == nil {
		t.Error("the image store was accepted as the state directory")
	}
	untouched(images, os.ModeDir|0o755, layout.FormatFile)

	for _, path := range []string{"", "relative/state", base + "/a/../state", base + "/state/"} {
		if _, err := Open(path, Options{}); err == nil {
			t.Errorf("the path %q was accepted", path)
		}
	}
}

// TestOpenRefusesADirectoryOfAnotherUser: the owner is checked before
// anything else, and the message gives the mode that was found.
func TestOpenRefusesADirectoryOfAnotherUser(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("every directory is root's to take")
	}
	// A directory of root's that every host has.
	const foreign = "/usr"
	var before unix.Stat_t
	if err := unix.Lstat(foreign, &before); err != nil || before.Uid == uint32(os.Geteuid()) {
		t.Skipf("%s is not a directory of another user here", foreign)
	}
	_, err := Open(foreign, Options{})
	if err == nil {
		t.Fatalf("%s, which belongs to uid %d, was accepted as the state directory", foreign, before.Uid)
	}
	for _, want := range []string{fmt.Sprintf("uid %d", before.Uid), fmt.Sprintf("%04o", before.Mode&0o7777), "left as it is"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error %q does not say %q", err, want)
		}
	}
}

// TestOpenClosesAnEmptyDirectoryToOthers: the format rule of the stores
// narrows a directory that is the user's and holds nothing. That is the one
// change of mode Open makes, and it never widens.
func TestOpenClosesAnEmptyDirectoryToOthers(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	r, err := Open(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if m := modeOf(t, root); m != os.ModeDir|0o700 {
		t.Errorf("mode %v, want drwx------", m)
	}
}

func TestCreate(t *testing.T) {
	for _, mask := range []int{0, 0o077} {
		underUmask(t, mask)
		r := openRegistry(t)
		at := time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC)
		r.now = func() time.Time { return at }
		s := newSession(t, r, 1000)

		if s.ID().IsZero() || s.Owner() != 1000 || !s.Created().Equal(at) {
			t.Errorf("session %s of uid %d created %v", s.ID(), s.Owner(), s.Created())
		}
		if want := filepath.Join(r.Root(), s.ID().String()); s.Dir() != want {
			t.Errorf("Dir() = %q, want %q", s.Dir(), want)
		}
		if m := modeOf(t, s.Dir()); m != os.ModeDir|0o700 {
			t.Errorf("under umask %03o the session directory has mode %v, want drwx------", mask, m)
		}
		for _, name := range []string{sessionLockFile, ownerFile} {
			if m := modeOf(t, filepath.Join(s.Dir(), name)); m != 0o600 {
				t.Errorf("under umask %03o %s has mode %v, want -rw-------", mask, name, m)
			}
		}
		b, err := os.ReadFile(filepath.Join(s.Dir(), ownerFile))
		if err != nil {
			t.Fatal(err)
		}
		var rec record
		if err := json.Unmarshal(b, &rec); err != nil || rec.ID != s.ID().String() || rec.Owner != 1000 || !rec.Created.Equal(at) {
			t.Errorf("owner record %q: %+v, %v", b, rec, err)
		}
		if h, err := held(s.Dir(), sessionLockFile); err != nil || !h {
			t.Errorf("the lock of a session that was just created is held: %v, %v", h, err)
		}

		other := newSession(t, r, 1000)
		if other.ID() == s.ID() {
			t.Error("two sessions got the same identifier")
		}

		// Close lets go of the lock and keeps the directory.
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if h, err := held(s.Dir(), sessionLockFile); err != nil || h {
			t.Errorf("the lock of a closed session is held: %v, %v", h, err)
		}
		if _, err := os.Stat(s.Dir()); err != nil {
			t.Errorf("Close removed the directory: %v", err)
		}
		if err := s.Close(); err != nil {
			t.Errorf("a second Close: %v", err)
		}
	}
}

// TestCreateWithTraverseGroup: a runtime that runs as the sandbox's own uid
// can search the directory of its session when it is given the group, and
// the directory is closed to everybody else, whatever the umask.
func TestCreateWithTraverseGroup(t *testing.T) {
	gid := uint32(os.Getgid())
	for _, mask := range []int{0, 0o077} {
		underUmask(t, mask)
		r := openRegistry(t)
		s, err := r.Create(CreateOptions{Owner: 1000, TraverseGID: &gid})
		if err != nil {
			t.Fatalf("under umask %03o: %v", mask, err)
		}
		t.Cleanup(func() { s.Close() })
		if m := modeOf(t, s.Dir()); m != os.ModeDir|0o710 {
			t.Errorf("under umask %03o the directory has mode %v, want drwx--x---", mask, m)
		}
		var st unix.Stat_t
		if err := unix.Lstat(s.Dir(), &st); err != nil {
			t.Fatal(err)
		}
		if st.Gid != gid {
			t.Errorf("the directory belongs to group %d, want %d", st.Gid, gid)
		}
		// The registry's own files stay the owner's alone.
		if m := modeOf(t, filepath.Join(s.Dir(), ownerFile)); m != 0o600 {
			t.Errorf("the owner record has mode %v, want -rw-------", m)
		}
	}
}

// fill puts into a session directory what a backend and a sandbox leave
// there: plain files, and a chain of directories far deeper than a process
// has descriptors for.
func fill(t *testing.T, dir string) {
	t.Helper()
	deep := filepath.Join(dir, "rw", "upper")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rw", "file"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(deep, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { unix.Close(fd) }()
	for i := 0; i < 300; i++ {
		if err := unix.Mkdirat(fd, "d", 0o755); err != nil {
			t.Fatal(err)
		}
		next, err := unix.Openat(fd, "d", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		unix.Close(fd)
		fd = next
	}
}

func TestRemove(t *testing.T) {
	r := openRegistry(t)
	s := newSession(t, r, 1000)
	keep := newSession(t, r, 1000)
	fill(t, s.Dir())
	if _, err := s.Busy(); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(s.Dir()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the directory is still there: %v", err)
	}
	if _, err := os.Stat(keep.Dir()); err != nil {
		t.Errorf("another session was touched: %v", err)
	}
	if err := s.Remove(context.Background()); err != nil {
		t.Errorf("a second Remove: %v", err)
	}
	if n, err := r.Held(1000); err != nil || n != 1 {
		t.Errorf("Held = %d, %v after one of two sessions was removed", n, err)
	}
}

// TestRemoveThatWasInterruptedIsFinishedWithoutAReport: an owner that began
// to remove its session and was cut short once the content was gone has
// released it. Whoever finds what is left removes it, even where orphans are
// kept, and tells nobody that a session was lost.
func TestRemoveThatWasInterruptedIsFinishedWithoutAReport(t *testing.T) {
	r := openRegistry(t)
	s := newSession(t, r, 1000)
	fill(t, s.Dir())

	// The context ends between two of the registry's own files, as the death
	// of the process would.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var order []string
	r.beforeOwnFile = func(name string) {
		order = append(order, name)
		if name == sessionLockFile {
			cancel()
		}
	}
	if err := s.Remove(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Remove with a context that ends half-way: %v", err)
	}
	r.beforeOwnFile = nil
	if exists(filepath.Join(s.Dir(), "rw")) || !exists(filepath.Join(s.Dir(), stampFile)) {
		t.Fatalf("the test needs a removal that stopped after the content and the lock file and before the stamp: %v", dirNames(t, s.Dir()))
	}
	if want := []string{busyFile, ownerFile, sessionLockFile}; !slices.Equal(order, want) {
		t.Errorf("the registry's files were taken in the order %v, want %v, the stamp last of all", order, want)
	}
	reported := 0
	opts := SweepOptions{RemoveOlderThan: -1, OnOrphan: func(Orphan) error { reported++; return nil }}

	// The owner dies.
	s.Close()
	rep, err := r.Sweep(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Entries) != 1 || rep.Entries[0].Kind != EntryOrphan || !rep.Entries[0].Removed {
		t.Errorf("sweep after the owner died: %+v", rep.Entries)
	}
	if reported != 0 {
		t.Errorf("a session its owner had released was reported as an orphan %d times", reported)
	}
	if _, err := os.Lstat(s.Dir()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the directory is still there: %v", err)
	}
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// TestAFailedRemoveTakesBackTheReleaseMark: an owner whose removal failed
// and who carries on is still an owner, and a command may be running. If it
// then dies, the sweep reports it: the removal that failed released nothing.
func TestAFailedRemoveTakesBackTheReleaseMark(t *testing.T) {
	r := openRegistry(t)
	s := newSession(t, r, 1000)
	fill(t, s.Dir())

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Remove(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatalf("Remove with a cancelled context: %v", err)
	}
	if !exists(filepath.Join(s.Dir(), "rw")) {
		t.Fatal("the test needs a removal that did not get to the content")
	}
	if exists(filepath.Join(s.Dir(), stampFile)) {
		t.Fatal("the session is still marked as released after a removal that failed before it removed anything")
	}

	s.Close()
	reported := 0
	rep, err := r.Sweep(context.Background(), SweepOptions{RemoveOlderThan: -1, OnOrphan: func(Orphan) error { reported++; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if reported != 1 || len(rep.Entries) != 1 || rep.Entries[0].Removed || !rep.Entries[0].Reported {
		t.Errorf("after the owner died: reported %d times, entries %+v; want one report and the directory kept", reported, rep.Entries)
	}
}

// TestRemoveDoesNotNeedTheMarkToBeWritten: on a full filesystem the mark
// cannot be written, and the removal that frees the space must go on.
func TestRemoveDoesNotNeedTheMarkToBeWritten(t *testing.T) {
	r := openRegistry(t)
	r.writeAtomic = func(*os.File, string, []byte, os.FileMode) error { return unix.ENOSPC }
	s := newSession(t, r, 1000)
	fill(t, s.Dir())
	if err := s.Remove(context.Background()); err != nil {
		t.Fatalf("Remove when the mark cannot be written: %v", err)
	}
	if exists(s.Dir()) {
		t.Error("the directory is still there")
	}
}

func TestLiveHeldAndBusyAcrossProcesses(t *testing.T) {
	r := openRegistry(t)
	const alice, bob, carol = 1000, 1001, 1002
	mine := newSession(t, r, alice)
	other := startHolder(t, r.Root(), true, alice, alice, bob)

	count := func(owner uint32, wantHeld, wantBusy int) {
		t.Helper()
		if n, err := r.Held(owner); err != nil || n != wantHeld {
			t.Errorf("Held(%d) = %d, %v; want %d", owner, n, err, wantHeld)
		}
		if n, err := r.Busy(owner); err != nil || n != wantBusy {
			t.Errorf("Busy(%d) = %d, %v; want %d", owner, n, err, wantBusy)
		}
	}
	count(alice, 3, 2)
	count(bob, 1, 1)
	count(carol, 0, 0)

	live, err := r.Live(alice)
	if err != nil {
		t.Fatal(err)
	}
	want := map[ids.ID]bool{mine.ID(): true, other.ids[0]: true, other.ids[1]: true}
	for _, info := range live {
		if !want[info.ID] || info.Owner != alice || info.Dir != filepath.Join(r.Root(), info.ID.String()) || info.Created.IsZero() {
			t.Errorf("Live lists %+v", info)
		}
		delete(want, info.ID)
	}
	if len(want) != 0 {
		t.Errorf("Live does not list %v", want)
	}

	// A command in this process counts too, and only while it runs.
	release, err := mine.Busy()
	if err != nil {
		t.Fatal(err)
	}
	count(alice, 3, 3)
	if _, err := mine.Busy(); !errors.Is(err, ErrBusy) {
		t.Errorf("a second command in a busy session: %v, want ErrBusy", err)
	}
	release()
	count(alice, 3, 2)
	release2, err := mine.Busy()
	if err != nil {
		t.Fatalf("Busy after the release: %v", err)
	}
	release2()

	// The other process is killed: the kernel lets go of what it held.
	other.kill()
	count(alice, 1, 0)
	count(bob, 0, 0)
	if _, err := os.Stat(filepath.Join(r.Root(), other.ids[0].String())); err != nil {
		t.Errorf("the directory of a dead owner's session is gone before any sweep: %v", err)
	}
}

// TestCountsIgnoreWhatIsNotASession: only a directory named after an
// identifier, with an owner record that names it, is counted.
func TestCountsIgnoreWhatIsNotASession(t *testing.T) {
	r := openRegistry(t)
	s := newSession(t, r, 1000)
	root := r.Root()
	// A directory with another session's record and a held lock.
	fake := strings.Repeat("ab", 16)
	if err := os.Mkdir(filepath.Join(root, fake), 0o700); err != nil {
		t.Fatal(err)
	}
	rec, err := os.ReadFile(filepath.Join(s.Dir(), ownerFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, fake, ownerFile), rec, 0o600); err != nil {
		t.Fatal(err)
	}
	lock, err := os.OpenFile(filepath.Join(root, fake, sessionLockFile), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	// A name that is not an identifier, and a file named like one.
	if err := os.Mkdir(filepath.Join(root, "not-a-session"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, strings.Repeat("cd", 16)), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := r.Held(1000); err != nil || n != 1 {
		t.Errorf("Held = %d, %v; want the one real session", n, err)
	}
}

// TestSweepWaitsForACreationInProgress: between the moment its directory
// exists and the moment its lock is held, a new session looks abandoned. A
// sweep that ran then would remove a session that is being handed to its
// owner.
func TestSweepWaitsForACreationInProgress(t *testing.T) {
	r := openRegistry(t)
	paused, resume := make(chan struct{}), make(chan struct{})
	r.afterMkdir = func() {
		close(paused)
		<-resume
	}
	created := make(chan *Session, 1)
	go func() {
		s, err := r.Create(CreateOptions{Owner: 1000})
		if err != nil {
			t.Error(err)
		}
		created <- s
	}()
	<-paused

	// Another process's view: its own registry on the same directory.
	sweeper, err := Open(r.Root(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer sweeper.Close()
	type result struct {
		rep SweepReport
		err error
	}
	swept := make(chan result, 1)
	orphans := 0
	go func() {
		rep, err := sweeper.Sweep(context.Background(), SweepOptions{OnOrphan: func(Orphan) error { orphans++; return nil }})
		swept <- result{rep, err}
	}()
	select {
	case res := <-swept:
		t.Fatalf("the sweep did not wait for the creation to finish: %+v, %v", res.rep.Entries, res.err)
	case <-time.After(100 * time.Millisecond):
	}
	close(resume)
	s := <-created
	if s == nil {
		t.FailNow()
	}
	defer s.Close()
	res := <-swept
	if res.err != nil {
		t.Fatal(res.err)
	}
	if len(res.rep.Entries) != 1 || res.rep.Entries[0].Kind != EntryLive || res.rep.Entries[0].ID != s.ID() {
		t.Errorf("the sweep reports %+v, want the new session as live", res.rep.Entries)
	}
	if orphans != 0 {
		t.Error("a session that was being created was reported as an orphan")
	}
	if _, err := os.Stat(filepath.Join(s.Dir(), ownerFile)); err != nil {
		t.Errorf("the new session was damaged: %v", err)
	}
}

// TestCreateAndSweepTogether runs creations and sweeps against each other:
// no session that an owner holds is ever reclaimed.
func TestCreateAndSweepTogether(t *testing.T) {
	r := openRegistry(t)
	const creators, each = 4, 15
	sessions := make(chan *Session, creators*each)
	stop := make(chan struct{})
	swept := make(chan error, 2)
	reported := make(chan ids.ID, creators*each)
	for i := 0; i < cap(swept); i++ {
		go func() {
			for {
				select {
				case <-stop:
					swept <- nil
					return
				default:
				}
				_, err := r.Sweep(context.Background(), SweepOptions{OnOrphan: func(o Orphan) error { reported <- o.ID; return nil }})
				if err != nil {
					swept <- err
					return
				}
			}
		}()
	}
	done := make(chan error, creators)
	for i := 0; i < creators; i++ {
		go func() {
			for j := 0; j < each; j++ {
				s, err := r.Create(CreateOptions{Owner: 1000})
				if err != nil {
					done <- err
					return
				}
				sessions <- s
			}
			done <- nil
		}()
	}
	for i := 0; i < creators; i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	for i := 0; i < cap(swept); i++ {
		if err := <-swept; err != nil {
			t.Fatal(err)
		}
	}
	close(sessions)
	close(reported)
	for id := range reported {
		t.Errorf("session %s was reported as an orphan while its owner held it", id)
	}
	n := 0
	for s := range sessions {
		n++
		if _, err := os.Stat(filepath.Join(s.Dir(), ownerFile)); err != nil {
			t.Errorf("session %s was reclaimed under its owner: %v", s.ID(), err)
		}
		s.Close()
	}
	if held, err := r.Held(1000); err != nil || held != 0 {
		t.Errorf("Held = %d, %v after every session was closed", held, err)
	}
	rep, err := r.Sweep(context.Background(), SweepOptions{})
	if err != nil {
		t.Fatal(err)
	}
	removed := 0
	for _, e := range rep.Entries {
		if e.Kind == EntryOrphan && e.Removed {
			removed++
		}
	}
	if removed != n {
		t.Errorf("the last sweep removed %d of %d closed sessions", removed, n)
	}
}
