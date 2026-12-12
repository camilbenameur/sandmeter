package image

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

// ent is one entry of a layer built by a test.
type ent struct {
	hdr  tar.Header
	body string
}

func fileE(name, body string, mode int64) ent {
	return ent{hdr: tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: mode, Size: int64(len(body))}, body: body}
}

func buildTar(t testing.TB, ents ...ent) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range ents {
		h := e.hdr
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatalf("write header %q: %v", h.Name, err)
		}
		if e.body != "" {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func readFile(t testing.TB, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func tarLayer(t testing.TB, ents ...ent) v1.Layer {
	t.Helper()
	b := buildTar(t, ents...)
	l, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(b)), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// forThisHost gives an image the platform of the machine the test runs on.
func forThisHost(t testing.TB, img v1.Image) v1.Image {
	t.Helper()
	return forPlatform(t, img, "linux", runtime.GOARCH)
}

func forPlatform(t testing.TB, img v1.Image, goos, arch string) v1.Image {
	t.Helper()
	cf, err := img.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	cf = cf.DeepCopy()
	cf.OS, cf.Architecture = goos, arch
	out, err := mutate.ConfigFile(img, cf)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// makeImage builds an image of the layers, for this host.
func makeImage(t testing.TB, layers ...v1.Layer) v1.Image {
	t.Helper()
	img, err := mutate.AppendLayers(empty.Image, layers...)
	if err != nil {
		t.Fatal(err)
	}
	return forThisHost(t, img)
}

// testRegistry is an in-process registry that counts what is asked of it.
type testRegistry struct {
	srv  *httptest.Server
	host string

	mu    sync.Mutex
	blobs map[string]int
	reqs  int
	// stall, when it is set, is called for every blob request before it is
	// served; it returns true when it dealt with the request itself.
	stall func(w http.ResponseWriter, r *http.Request) bool
}

func newRegistry(t testing.TB) *testRegistry {
	t.Helper()
	reg := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	tr := &testRegistry{blobs: map[string]int{}}
	tr.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tr.mu.Lock()
		tr.reqs++
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/blobs/") {
			tr.blobs[r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]]++
		}
		stall := tr.stall
		tr.mu.Unlock()
		if stall != nil && r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/blobs/") && stall(w, r) {
			return
		}
		reg.ServeHTTP(w, r)
	}))
	t.Cleanup(tr.srv.Close)
	tr.host = strings.TrimPrefix(tr.srv.URL, "http://")
	return tr
}

// push writes an image or an index under repo:tag and returns the reference.
func (tr *testRegistry) push(t testing.TB, repo, tag string, img any) string {
	t.Helper()
	ref := tr.host + "/" + repo + ":" + tag
	r, err := name.ParseReference(ref)
	if err != nil {
		t.Fatal(err)
	}
	switch v := img.(type) {
	case v1.Image:
		err = remote.Write(r, v)
	case v1.ImageIndex:
		err = remote.WriteIndex(r, v)
	default:
		t.Fatalf("cannot push a %T", img)
	}
	if err != nil {
		t.Fatalf("push %s: %v", ref, err)
	}
	return ref
}

// blobCount returns how many times the blob with the digest was downloaded.
func (tr *testRegistry) blobCount(hex string) int {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return tr.blobs["sha256:"+hex]
}

// totalBlobs returns the number of blob downloads of any kind.
func (tr *testRegistry) totalBlobs() int {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	n := 0
	for _, c := range tr.blobs {
		n += c
	}
	return n
}

// pushTestImage serves a two-layer image from an in-process registry and
// returns its reference. The second layer deletes a file of the first.
func pushTestImage(t testing.TB) string {
	t.Helper()
	tr := newRegistry(t)
	img := makeImage(t,
		tarLayer(t, fileE("etc/os", "one", 0o644), fileE("etc/old", "old", 0o644)),
		tarLayer(t, fileE("etc/os", "two", 0o644), fileE("etc/.wh.old", "", 0o644)),
	)
	img, err := mutate.Config(img, v1.Config{
		Env:        []string{"A=1"},
		Entrypoint: []string{"/bin/sh"},
		Cmd:        []string{"-c", "true"},
		WorkingDir: "/work",
		User:       "1000",
	})
	if err != nil {
		t.Fatal(err)
	}
	return tr.push(t, "test/img", "v1", img)
}

// procSpawner plays the fetcher inside the test process: it runs the same
// function that the real fetcher runs, with the process-wide steps replaced
// by hooks, over pipes.
type procSpawner struct {
	hooks hooks
	mu    sync.Mutex
	// spawned counts the fetchers started.
	spawned int
}

func newProcSpawner() *procSpawner {
	return &procSpawner{hooks: hooks{
		euid:       func() int { return 1000 },
		restrict:   func() error { return nil },
		filter:     func([]byte) error { return nil },
		limitTasks: func(uint64) error { return nil },
	}}
}

type procFetcher struct {
	ctlW   *io.PipeWriter
	outR   *io.PipeReader
	done   chan struct{}
	err    error
	killed chan struct{}
	once   sync.Once
}

func (p *procSpawner) Spawn(ctx context.Context, cfg SpawnConfig) (Fetcher, error) {
	p.mu.Lock()
	p.spawned++
	p.mu.Unlock()
	ctlR, ctlW := io.Pipe()
	outR, outW := io.Pipe()
	f := &procFetcher{ctlW: ctlW, outR: outR, done: make(chan struct{}), killed: make(chan struct{})}
	go func() {
		defer close(f.done)
		err := runFetch(ctlR, outW, p.hooks)
		if err != nil {
			text := err.Error()
			if len(text) > maxErrorFrame {
				text = text[:maxErrorFrame]
			}
			_ = writeFrame(outW, frameError, []byte(text))
		}
		f.err = err
		outW.Close()
		ctlR.Close()
	}()
	go func() {
		select {
		case <-ctx.Done():
			f.Kill()
		case <-f.done:
		}
	}()
	return f, nil
}

func (f *procFetcher) Control() io.WriteCloser { return f.ctlW }
func (f *procFetcher) Output() io.Reader       { return f.outR }
func (f *procFetcher) Wait() error {
	f.ctlW.Close()
	<-f.done
	return f.err
}
func (f *procFetcher) Kill() {
	f.once.Do(func() {
		f.outR.CloseWithError(io.ErrClosedPipe)
		f.ctlW.CloseWithError(io.ErrClosedPipe)
	})
}

// skipAsRoot skips a test that pulls as an unprivileged process: the store
// of such a test has no id base, which a pull as root refuses, and records
// whiteouts where root makes real ones. The job that runs this package as
// root has its own tests (TestRoot..., behind the integration tag), which
// pull with an id base and judge what only root can do.
func skipAsRoot(t testing.TB) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("a test of the unprivileged pull; the tests that run as root are the TestRoot ones")
	}
}

// umaskSet sets the umask of the process and returns the previous one.
func umaskSet(mask int) int { return unix.Umask(mask) }

// newTestStore returns a store in a fresh directory that fetches from a
// registry on the loopback with a fetcher that runs in the test process.
func newTestStore(t testing.TB) (*Store, *procSpawner) {
	t.Helper()
	skipAsRoot(t)
	sp := newProcSpawner()
	return &Store{Root: t.TempDir() + "/store", Spawner: sp, Insecure: true}, sp
}
