package image_test

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"

	"github.com/camilbenameur/sandmeter/internal/hidden"
	"github.com/camilbenameur/sandmeter/internal/image"
	"github.com/camilbenameur/sandmeter/internal/testhost"
)

// TestMain makes the test binary what sandmeterd is for the fetcher: a
// program that hands control to a hidden entry point before anything else.
// The tests of this file start the real fetcher, a process of its own, by
// executing the test binary with the hidden argument.
func TestMain(m *testing.M) {
	hidden.Dispatch(os.Args)
	if len(os.Args) == 2 && os.Args[1] == closeInheritedArg {
		reportDescriptors()
	}
	os.Exit(testhost.Main(m))
}

// stallable is a registry that can be made to stop sending in the middle of
// the first layer.
type stallable struct {
	srv   *httptest.Server
	host  string
	layer string
	stall chan struct{}
	mu    sync.Mutex
	hits  int
}

func newStallable(t *testing.T, stallLayer bool) (*stallable, string) {
	t.Helper()
	body := bytes.Repeat([]byte("data"), 1<<16)
	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(tarOf(t, "payload", body))), nil
	}, tarball.WithCompressionLevel(0))
	if err != nil {
		t.Fatal(err)
	}
	img, err := mutate.AppendLayers(empty.Image, layer)
	if err != nil {
		t.Fatal(err)
	}
	cf, _ := img.ConfigFile()
	cf = cf.DeepCopy()
	cf.OS, cf.Architecture = "linux", runtime.GOARCH
	if img, err = mutate.ConfigFile(img, cf); err != nil {
		t.Fatal(err)
	}
	d, _ := layer.Digest()
	size, _ := layer.Size()

	s := &stallable{layer: d.String(), stall: make(chan struct{})}
	reg := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if stallLayer && r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/blobs/"+s.layer) {
			s.mu.Lock()
			s.hits++
			s.mu.Unlock()
			// Announce everything, send a little, and stop.
			w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
			w.WriteHeader(http.StatusOK)
			w.Write(make([]byte, 100))
			w.(http.Flusher).Flush()
			select {
			case <-s.stall:
			case <-r.Context().Done():
			}
			return
		}
		reg.ServeHTTP(w, r)
	}))
	t.Cleanup(func() { close(s.stall); s.srv.Close() })
	s.host = strings.TrimPrefix(s.srv.URL, "http://")
	ref := s.host + "/test/stall:v1"
	r, err := name.ParseReference(ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(r, img); err != nil {
		t.Fatal(err)
	}
	return s, ref
}

func tarOf(t *testing.T, name string, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o644, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// allowAll is a syscall filter that allows everything: the one instruction
// BPF_RET|BPF_K with SECCOMP_RET_ALLOW. It is what a test can install on a
// process without changing what the process does, and it makes the kernel
// report the process as filtered.
func allowAll() []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint16(b, 0x0006)
	binary.LittleEndian.PutUint32(b[4:], 0x7fff0000)
	return b
}

func newStore(t *testing.T) *image.Store {
	t.Helper()
	// A pull as root needs an id base and runs the fetcher under another id;
	// the tests of that are the TestRoot ones, behind the integration tag.
	if os.Geteuid() == 0 {
		t.Skip("a test of the unprivileged pull; the tests that run as root are the TestRoot ones")
	}
	return &image.Store{Root: filepath.Join(t.TempDir(), "store"), Insecure: true}
}

// fetchers lists the fetcher processes that are children of this one.
func fetchers(t *testing.T) []int {
	t.Helper()
	ents, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatal(err)
	}
	var pids []int
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		cmd, err := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		if err != nil || !bytes.Contains(cmd, []byte("__fetch")) {
			continue
		}
		stat, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		// pid (comm) state ppid ...
		rest := stat[bytes.LastIndexByte(stat, ')')+2:]
		fields := strings.Fields(string(rest))
		if len(fields) > 1 && fields[1] == strconv.Itoa(os.Getpid()) {
			pids = append(pids, pid)
		}
	}
	return pids
}

func TestThePullRunsInAFetcherOfItsOwn(t *testing.T) {
	_, ref := newStallable(t, false)
	s := newStore(t)
	img, err := s.Pull(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	if !img.FetchUnfiltered {
		t.Error("with no filter the result must say that the fetch was unfiltered")
	}
	if len(img.Layers) != 1 {
		t.Fatalf("layers %v", img.Layers)
	}
	if fi, err := os.Stat(filepath.Join(img.Layers[0], "payload")); err != nil || fi.Size() != 4<<16 {
		t.Fatalf("payload: %v, %v", fi, err)
	}
	if left := fetchers(t); len(left) != 0 {
		t.Errorf("fetchers still running after the pull: %v", left)
	}
}

func TestAStalledRegistryEndsThePullWithinTheIdleTimeout(t *testing.T) {
	_, ref := newStallable(t, true)
	s := newStore(t)
	s.IdleTimeout = 400 * time.Millisecond
	start := time.Now()
	_, err := s.Pull(context.Background(), ref)
	if err == nil {
		t.Fatal("a registry that stopped sending in the middle of a layer was waited for")
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("the pull took %v to give up, the idle timeout is 400ms", d)
	}
	if !strings.Contains(err.Error(), "nothing for") {
		t.Errorf("the error does not say what happened: %v", err)
	}
	if left := fetchers(t); len(left) != 0 {
		t.Errorf("fetchers still running: %v", left)
	}
	if m, _ := filepath.Glob(filepath.Join(s.Root, "layers", "*", ".tmp-*")); len(m) != 0 {
		t.Errorf("temporary trees left: %v", m)
	}
}

func TestACancelledContextKillsTheFetcher(t *testing.T) {
	st, ref := newStallable(t, true)
	s := newStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { _, err := s.Pull(ctx, ref); errc <- err }()
	waitFor(t, func() bool { st.mu.Lock(); defer st.mu.Unlock(); return st.hits > 0 })
	cancel()
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("the cancelled pull succeeded")
		}
		// The cause is the cancellation, not the short stream that the
		// killed fetcher left behind.
		if !errors.Is(err, context.Canceled) {
			t.Errorf("the error of a cancelled pull does not wrap context.Canceled: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the pull did not stop when its context was cancelled")
	}
	if left := fetchers(t); len(left) != 0 {
		t.Errorf("fetchers still running: %v", left)
	}
}

// A pull that is given a deadline by the store ends when it is over, however
// patiently the registry keeps the idle timers satisfied.
func TestThePullHasADeadlineOfItsOwn(t *testing.T) {
	_, ref := newStallable(t, true)
	s := newStore(t)
	s.Timeout = 1500 * time.Millisecond
	start := time.Now()
	_, err := s.Pull(context.Background(), ref)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Pull = %v, want the deadline", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("the pull took %v with a deadline of 1.5s", d)
	}
	if left := fetchers(t); len(left) != 0 {
		t.Errorf("fetchers still running: %v", left)
	}
}

// closeInheritedArg makes the test binary report which descriptors it holds
// after the fetcher's step that closes the inherited ones. The binary is
// started by TestTheFetcherClosesWhatItInherited and answers in TestMain.
const closeInheritedArg = "__test-close-inherited"

// The fetcher is started by whoever runs the binary, with the descriptors
// that process left open: it closes all but its control channel. Three
// descriptors are handed to a child the way a parent leaves them (not
// close-on-exec), and the child, after the step, holds the first and no
// other.
func TestTheFetcherClosesWhatItInherited(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var extra []*os.File
	for i := 0; i < 3; i++ {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close(); w.Close() })
		extra = append(extra, r)
	}
	cmd := exec.Command(exe, closeInheritedArg)
	cmd.ExtraFiles = extra // descriptors 3, 4 and 5 of the child
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if got := strings.TrimSpace(string(out)); got != "3" {
		t.Errorf("after the step the child holds the descriptors %q, want only 3 (the control channel)", got)
	}
}

// reportDescriptors is what the child of TestTheFetcherClosesWhatItInherited
// runs: it closes from descriptor 4 as the fetcher does and prints the
// numbers of the pipes it still holds.
func reportDescriptors() {
	image.CloseInherited(4)
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	var held []string
	for _, e := range ents {
		// Descriptors 0 to 2 are the child's own pipes to its parent.
		if n, err := strconv.Atoi(e.Name()); err != nil || n < 3 {
			continue
		}
		if link, err := os.Readlink("/proc/self/fd/" + e.Name()); err == nil && strings.HasPrefix(link, "pipe:[") {
			held = append(held, e.Name())
		}
	}
	fmt.Println(strings.Join(held, " "))
	os.Exit(0)
}

// What the real fetcher sets on itself is visible in its limits.
func TestTheFetcherIsBounded(t *testing.T) {
	st, ref := newStallable(t, true)
	s := newStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errc := make(chan error, 1)
	go func() { _, err := s.Pull(ctx, ref); errc <- err }()
	waitFor(t, func() bool { st.mu.Lock(); defer st.mu.Unlock(); return st.hits > 0 })
	pids := fetchers(t)
	if len(pids) != 1 {
		t.Fatalf("fetchers: %v", pids)
	}
	limits, err := os.ReadFile("/proc/" + strconv.Itoa(pids[0]) + "/limits")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Max core file size", "Max file size", "Max data size"} {
		line := ""
		for _, l := range strings.Split(string(limits), "\n") {
			if strings.HasPrefix(l, want) {
				line = l
			}
		}
		f := strings.Fields(strings.TrimPrefix(line, want))
		if len(f) < 2 {
			t.Fatalf("no %q in the limits of the fetcher:\n%s", want, limits)
		}
		wantVal := "0"
		if want == "Max data size" {
			wantVal = "1073741824"
		}
		if f[0] != wantVal || f[1] != wantVal {
			t.Errorf("%s of the fetcher is %v, want %s", want, f[:2], wantVal)
		}
	}
	cancel()
	<-errc
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("timed out waiting for a condition")
}

// seccompOf returns the Seccomp lines of every task of the process.
func seccompOf(pid int) ([]string, error) {
	tasks, err := os.ReadDir("/proc/" + strconv.Itoa(pid) + "/task")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, task := range tasks {
		status, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/task/" + task.Name() + "/status")
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(status), "\n") {
			if strings.HasPrefix(line, "Seccomp:") {
				out = append(out, strings.TrimSpace(strings.TrimPrefix(line, "Seccomp:")))
			}
		}
	}
	return out, nil
}

func TestTheFilterOfTheStartIsInstalledOnEveryThreadOfTheFetcher(t *testing.T) {
	st, ref := newStallable(t, true)
	s := newStore(t)
	s.FetchFilter = allowAll()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errc := make(chan error, 1)
	go func() { _, err := s.Pull(ctx, ref); errc <- err }()
	// The fetcher is in the middle of a layer: it filtered itself before it
	// spoke to the registry.
	waitFor(t, func() bool { st.mu.Lock(); defer st.mu.Unlock(); return st.hits > 0 })
	pids := fetchers(t)
	if len(pids) != 1 {
		t.Fatalf("fetchers: %v", pids)
	}
	modes, err := seccompOf(pids[0])
	if err != nil || len(modes) < 2 {
		t.Fatalf("seccomp lines: %v, %v", modes, err)
	}
	for i, m := range modes {
		if m != "2" {
			t.Errorf("task %d of the fetcher reports Seccomp: %s, want 2 (filter mode)", i, m)
		}
	}
	cancel()
	<-errc
}

func TestAPullWithAFilterSucceeds(t *testing.T) {
	_, ref := newStallable(t, false)
	s := newStore(t)
	s.FetchFilter = allowAll()
	img, err := s.Pull(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	if img.FetchUnfiltered {
		t.Error("the fetcher ran under a filter and the result says it did not")
	}
}

func TestAFilterThatCannotBeInstalledEndsTheFetcher(t *testing.T) {
	_, ref := newStallable(t, false)
	for name, prog := range map[string][]byte{
		"not instructions": []byte("12345"),
		// One instruction with an operation the kernel does not know.
		"bad opcode": {0xff, 0xff, 0, 0, 0, 0, 0, 0},
	} {
		s := newStore(t)
		s.FetchFilter = prog
		_, err := s.Pull(context.Background(), ref)
		if err == nil || !strings.Contains(err.Error(), "syscall filter") {
			t.Errorf("%s: Pull = %v", name, err)
		}
		if left := fetchers(t); len(left) != 0 {
			t.Errorf("%s: fetchers still running: %v", name, left)
		}
	}
}

func TestTheFetcherRefusesToRunByHand(t *testing.T) {
	// No handshake on descriptor 3: the entry point says what it is and
	// exits, whatever else it was given.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "__fetch")
	cmd.Env = []string{"PATH=/usr/bin"}
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("__fetch ran by hand: %s", out)
	}
	if !strings.Contains(string(out), "__fetch") {
		t.Errorf("output: %q", out)
	}
}
