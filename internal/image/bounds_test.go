package image

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/untar"
)

// padded is a tar with n zero bytes after its end-of-archive blocks. The
// diff id of the layer covers them, so a pull that hashes without bound
// accepts it.
func padded(t testing.TB, n int, ents ...ent) []byte {
	t.Helper()
	return append(buildTar(t, ents...), make([]byte, n)...)
}

func TestWhatFollowsTheEndOfAnArchiveIsBounded(t *testing.T) {
	for _, tc := range []struct {
		name string
		pad  int
		want string // empty: the pull succeeds
	}{
		{"the padding of a blocking factor", 9 * 1024, ""},
		{"as much as is allowed", maxTrailer, ""},
		{"one byte more", maxTrailer + 1, "after the end of its archive"},
		{"a stream that does not stop", 3 * maxTrailer, "after the end of its archive"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := craft(t, [][]byte{padded(t, tc.pad, fileE("a", "one", 0o644))}, nil)
			img, s, err := pullWith(t, pullRef, &scripted{d: d, run: serveAll})
			if tc.want == "" {
				if err != nil {
					t.Fatalf("Pull = %v", err)
				}
				if len(img.Layers) != 1 {
					t.Fatalf("image = %+v", img)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) || !errors.Is(err, untar.ErrLimit) {
				t.Fatalf("Pull = %+v, %v; want an error with %q", img, err, tc.want)
			}
			if left := tempTrees(t, s); len(left) != 0 {
				t.Errorf("temporary trees left: %v", left)
			}
		})
	}
}

// Layers that each stay under their own cap can add up to more than one
// pull may take from a fetcher.
func TestTheStreamsOfAllLayersTogetherAreCapped(t *testing.T) {
	var tars [][]byte
	for i := range 3 {
		var ents []ent
		for j := range 5000 {
			ents = append(ents, fileE(fmt.Sprintf("l%d/f%05d", i, j), "", 0o644))
		}
		tars = append(tars, buildTar(t, ents...))
	}
	d := craft(t, tars, nil)
	// One layer is about 2.6 MB of headers: under the 3 MiB each may send,
	// and three of them over the 5 MiB that the pull may take.
	skipAsRoot(t)
	s := &Store{
		Root:    t.TempDir() + "/store",
		Spawner: &scripted{d: d, run: serveAll},
		Limits:  Limits{MaxImageBytes: 1 << 20, MaxLayers: 3},
	}
	_, err := s.Pull(context.Background(), pullRef)
	if err == nil || !errors.Is(err, untar.ErrLimit) || !strings.Contains(err.Error(), "longer than it can be") {
		t.Fatalf("Pull = %v", err)
	}
	if left := tempTrees(t, s); len(left) != 0 {
		t.Errorf("temporary trees left: %v", left)
	}
}

// A layer that expands past what its manifest said is stopped when the free
// space reaches the floor, not when the disk is full.
func TestTheFloorIsKeptWhileALayerIsExtracted(t *testing.T) {
	d := craft(t, [][]byte{buildTar(t, fileE("big", strings.Repeat("x", 100_000), 0o644))}, nil)
	skipAsRoot(t)
	var calls atomic.Int32
	s := &Store{
		Root:       t.TempDir() + "/store",
		Spawner:    &scripted{d: d, run: serveAll},
		floorEvery: 4096,
		statfs: func(path string, st *unix.Statfs_t) error {
			st.Bsize = 4096
			// The first look, before anything is downloaded, finds room;
			// the disk fills while the layer is written.
			if calls.Add(1) == 1 {
				st.Bavail = 1 << 30
			} else {
				st.Bavail = 10
			}
			return nil
		},
	}
	_, err := s.Pull(context.Background(), pullRef)
	if err == nil || !strings.Contains(err.Error(), "not enough free space") || !strings.Contains(err.Error(), "while layer") {
		t.Fatalf("Pull = %v", err)
	}
	if calls.Load() < 2 {
		t.Errorf("the free space was looked at %d times", calls.Load())
	}
	if left := tempTrees(t, s); len(left) != 0 {
		t.Errorf("temporary trees left: %v", left)
	}
	if m, _ := filepath.Glob(filepath.Join(s.Root, "layers", "*", "sha256", "*.complete")); len(m) != 0 {
		t.Errorf("a layer was installed: %v", m)
	}
}

// The sizes of the layers are what a registry says: a sum that wraps round
// to a negative number must not pass the check of the free space.
func TestSizesThatOverflowDoNotPassTheSpaceCheck(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "layers"), 0o700); err != nil {
		t.Fatal(err)
	}
	ref, err := ParseReference(pullRef)
	if err != nil {
		t.Fatal(err)
	}
	p := &pull{s: &Store{}, root: root, ref: ref, lim: Limits{}.withDefaults()}
	v := &verified{layerSizes: []int64{math.MaxInt64, math.MaxInt64, 5}}
	dirs := []string{filepath.Join(root, "a"), filepath.Join(root, "b"), filepath.Join(root, "c")}
	if err := p.checkSpace(v, dirs); err == nil || !strings.Contains(err.Error(), "not enough free space") {
		t.Fatalf("checkSpace = %v, want a refusal", err)
	}
	// And a small image still passes.
	v = &verified{layerSizes: []int64{1000}}
	if err := p.checkSpace(v, dirs[:1]); err != nil {
		t.Fatalf("checkSpace of a small image = %v", err)
	}
}

// What is written on the standard error of a fetcher can come from a
// registry, and goes to a terminal and to logs.
func TestWhatTheFetcherWritesOnItsStandardErrorIsQuoted(t *testing.T) {
	tl := &tail{max: 2048}
	tl.Write([]byte("registry said: \x1b]0;hijack\x07\x1b[2J line\none\n"))
	got := tl.text()
	for _, r := range got {
		if r < ' ' || r == 0x7f {
			t.Fatalf("the text holds the control character %q: %q", r, got)
		}
	}
	if !strings.Contains(got, `\x1b`) || !strings.Contains(got, "registry said") {
		t.Errorf("text = %q", got)
	}
	if (&tail{max: 10}).text() != "" {
		t.Error("an empty tail has text")
	}
}

// A fetcher that crashed writes the reason first and a long dump after it:
// the text keeps both ends.
func TestTheTextOfAFetcherThatCrashedKeepsItsFirstWords(t *testing.T) {
	tl := &tail{max: 64}
	tl.Write([]byte("fatal error: the reason\n"))
	for range 50 {
		tl.Write([]byte("goroutine 1 [running]: frame frame frame\n"))
	}
	tl.Write([]byte("the very end"))
	got := tl.text()
	for _, want := range []string{"fatal error: the reason", "[...]", "the very end"} {
		if !strings.Contains(got, want) {
			t.Errorf("text = %q, want it to contain %q", got, want)
		}
	}
	short := &tail{max: 64}
	short.Write([]byte("brief"))
	if got := short.text(); got != `: "brief"` {
		t.Errorf("a short text is %q", got)
	}
}

// slowExit is a fetcher that ends only when it is killed.
type slowExit struct {
	killed chan struct{}
	once   sync.Once
	exits  bool
}

func (f *slowExit) Control() io.WriteCloser { return nil }
func (f *slowExit) Output() io.Reader       { return nil }
func (f *slowExit) Wait() error {
	if f.exits {
		return nil
	}
	<-f.killed
	return nil
}
func (f *slowExit) Kill() { f.once.Do(func() { close(f.killed) }) }

func TestAFetcherThatDoesNotExitAfterDoneIsKilled(t *testing.T) {
	f := &slowExit{killed: make(chan struct{})}
	start := time.Now()
	err := waitForExit(f, 100*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "did not exit") {
		t.Fatalf("waitForExit = %v", err)
	}
	select {
	case <-f.killed:
	default:
		t.Error("the fetcher was not killed")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
	if err := waitForExit(&slowExit{exits: true, killed: make(chan struct{})}, time.Second); err != nil {
		t.Errorf("a fetcher that exits: %v", err)
	}
}

// A program that was started as the fetcher and is none says what to fix.
func TestAProgramThatIsNotAFetcherIsToldSo(t *testing.T) {
	// What a test binary prints when it is run with an argument it does not
	// know, and no TestMain hands it over.
	sc := &scripted{raw: []byte("-test.run flag provided but not defined: __fetch\nUsage of /tmp/x.test:\n")}
	_, _, err := pullWith(t, pullRef, sc)
	if err == nil || !strings.Contains(err.Error(), "hidden.Dispatch") || !strings.Contains(err.Error(), "__fetch") {
		t.Fatalf("Pull = %v", err)
	}
	if strings.Contains(err.Error(), "broke the protocol") && !strings.Contains(err.Error(), "did not behave") {
		t.Errorf("the error is the bare protocol error: %v", err)
	}
	// One that writes nothing is given up on, within the time a fetcher has
	// to greet.
	skipAsRoot(t)
	s := &Store{Root: t.TempDir() + "/store", Spawner: &scripted{raw: []byte{}}, helloTimeout: 150 * time.Millisecond}
	start := time.Now()
	_, err = s.Pull(context.Background(), pullRef)
	if err == nil || !strings.Contains(err.Error(), "did not greet") || !strings.Contains(err.Error(), "hidden.Dispatch") {
		t.Fatalf("Pull of a silent program = %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v to give up on a program that never greeted", d)
	}
}

// A fetcher that says it failed is believed about that, not taken for a
// program that is no fetcher.
func TestAFetcherThatFailsAfterTheGreetingIsNotMistakenForAnotherProgram(t *testing.T) {
	d := craft(t, twoLayers(t), nil)
	sc := &scripted{d: d, run: func(d docs, cmds *bufio.Reader, out io.Writer) error {
		return writeFrame(out, frameError, []byte("the registry said no"))
	}}
	_, _, err := pullWith(t, pullRef, sc)
	if err == nil || !strings.Contains(err.Error(), "the registry said no") || strings.Contains(err.Error(), "hidden.Dispatch") {
		t.Fatalf("Pull = %v", err)
	}
}

// Only a fetcher with an id of its own is asked to limit the tasks of its
// id: under the id of a user, who has many, that would stop it.
func TestTheRequestAsksForATaskLimitOnlyForAnIdOfItsOwn(t *testing.T) {
	ref, err := ParseReference(pullRef)
	if err != nil {
		t.Fatal(err)
	}
	for _, dedicated := range []bool{false, true} {
		p := &pull{s: &Store{}, ref: ref, lim: Limits{}.withDefaults(), dedicated: dedicated}
		got := p.request().MaxTasks
		if dedicated && got != fetchMaxTasks || !dedicated && got != 0 {
			t.Errorf("dedicated %v: MaxTasks = %d", dedicated, got)
		}
	}
}

func TestTwoStoresOpeningAnEmptyDirectoryTogetherBothSucceed(t *testing.T) {
	skipAsRoot(t)
	base := t.TempDir()
	for round := range 150 {
		root := filepath.Join(base, fmt.Sprint(round), "store")
		var wg sync.WaitGroup
		errs := make(chan error, 8)
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				s := &Store{Root: root}
				if _, err := s.open(); err != nil {
					errs <- err
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("round %d: a store that was opened at the same time as another: %v", round, err)
		}
	}
}

func TestATreeThatIsBeingExtractedIsNotSwept(t *testing.T) {
	skipAsRoot(t)
	s, _ := newTestStore(t)
	root, err := s.open()
	if err != nil {
		t.Fatal(err)
	}
	base := s.baseDir(root)
	if err := os.MkdirAll(filepath.Join(base, "sha256"), 0o700); err != nil {
		t.Fatal(err)
	}
	live := strings.Repeat("a", 64)
	dead := strings.Repeat("b", 64)
	liveTree := filepath.Join(base, tempTreePrefix+live+"-1")
	deadTree := filepath.Join(base, tempTreePrefix+dead+"-1")
	for _, d := range []string{liveTree, deadTree} {
		if err := os.MkdirAll(filepath.Join(d, "top"), 0o700); err != nil {
			t.Fatal(err)
		}
		long := time.Now().Add(-5 * time.Hour)
		if err := os.Chtimes(d, long, long); err != nil {
			t.Fatal(err)
		}
	}

	// The process that extracts the layer holds its lock, and its tree has
	// not changed for hours: a large layer below one top directory.
	unlock, err := lockFile(context.Background(), filepath.Join(base, "sha256", live+".lock"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(liveTree); err != nil {
		t.Errorf("the tree of a layer that is being extracted was removed: %v", err)
	}
	if _, err := os.Lstat(deadTree); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the tree of a layer nobody extracts is still there: %v", err)
	}

	unlock()
	if err := s.sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(liveTree); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a tree that nobody extracts any more is still there: %v", err)
	}
}
