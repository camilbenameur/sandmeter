package image_test

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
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
	case <-time.After(10 * time.Second):
		t.Fatal("the pull did not stop when its context was cancelled")
	}
	if left := fetchers(t); len(left) != 0 {
		t.Errorf("fetchers still running: %v", left)
	}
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
