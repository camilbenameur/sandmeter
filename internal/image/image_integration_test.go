//go:build integration

package image_test

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/image"
	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/internal/testhost"
)

// These tests need root: they pull as root with an id base, which makes the
// fetcher run under the id base plus 65536 and the extraction give files to
// the ids of the sandbox. They are not run on a development machine.

// shift is far from any account of the host.
const shift uint32 = 1_500_000_000

// layerBuilder builds the layer tars of the images these tests pull.
type layerBuilder struct {
	buf bytes.Buffer
	tw  *tar.Writer
}

func newLayer() *layerBuilder {
	l := &layerBuilder{}
	l.tw = tar.NewWriter(&l.buf)
	return l
}

func (l *layerBuilder) add(h tar.Header, body string) *layerBuilder {
	h.Size = int64(len(body))
	if err := l.tw.WriteHeader(&h); err != nil {
		panic(err)
	}
	if _, err := l.tw.Write([]byte(body)); err != nil {
		panic(err)
	}
	return l
}

func (l *layerBuilder) bytes() []byte {
	if err := l.tw.Close(); err != nil {
		panic(err)
	}
	return l.buf.Bytes()
}

// serve pushes an image of the given layers to a registry on the loopback
// and returns its reference. When stall is set, the first layer's blob is
// announced and never finished, so that the fetcher stays alive.
func serve(t *testing.T, layers [][]byte, stall chan struct{}) (ref string, stalled chan struct{}) {
	t.Helper()
	var ls []mutate.Addendum
	for _, b := range layers {
		b := b
		l, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil })
		if err != nil {
			t.Fatal(err)
		}
		ls = append(ls, mutate.Addendum{Layer: l})
	}
	img, err := mutate.Append(empty.Image, ls...)
	if err != nil {
		t.Fatal(err)
	}
	cf, _ := img.ConfigFile()
	cf = cf.DeepCopy()
	cf.OS, cf.Architecture = "linux", runtime.GOARCH
	if img, err = mutate.ConfigFile(img, cf); err != nil {
		t.Fatal(err)
	}
	first, _ := img.Layers()
	d0, _ := first[0].Digest()
	size0, _ := first[0].Size()

	stalled = make(chan struct{}, 1)
	reg := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if stall != nil && r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/blobs/"+d0.String()) {
			w.Header().Set("Content-Length", strconv.FormatInt(size0, 10))
			w.WriteHeader(http.StatusOK)
			w.Write(make([]byte, 10))
			w.(http.Flusher).Flush()
			select {
			case stalled <- struct{}{}:
			default:
			}
			select {
			case <-stall:
			case <-r.Context().Done():
			}
			return
		}
		reg.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	ref = strings.TrimPrefix(srv.URL, "http://") + "/test/root:v1"
	r, err := name.ParseReference(ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(r, img); err != nil {
		t.Fatal(err)
	}
	return ref, stalled
}

func asRoot(t *testing.T) {
	t.Helper()
	testhost.Require(t, testhost.Root)
	testhost.AssertClean(t)
}

// Nothing a layer says can give a file to an account of the host, keep a
// setuid bit on a squashed owner, or leave a directory to host root.
func TestRootNoFileLeavesTheRangeOfTheSandbox(t *testing.T) {
	asRoot(t)
	layer := newLayer().
		add(tar.Header{Typeflag: tar.TypeReg, Name: "bin/su", Mode: 0o4755, Uid: 1_000_000, Gid: 1_000_000}, "su").
		add(tar.Header{Typeflag: tar.TypeReg, Name: "bin/ok", Mode: 0o4755, Uid: 1000, Gid: 1000}, "ok").
		add(tar.Header{Typeflag: tar.TypeReg, Name: "deep/ly/nested/file", Mode: 0o644, Uid: 5, Gid: 5}, "x").
		add(tar.Header{Typeflag: tar.TypeReg, Name: "etc/.wh.gone", Mode: 0o644}, "").
		add(tar.Header{Typeflag: tar.TypeDir, Name: "opq/", Mode: 0o755}, "").
		add(tar.Header{Typeflag: tar.TypeReg, Name: "opq/.wh..wh..opq", Mode: 0o644}, "").
		bytes()
	ref, _ := serve(t, [][]byte{layer}, nil)

	s := &image.Store{Root: filepath.Join(t.TempDir(), "images"), IDShift: shift, Insecure: true}
	img, err := s.Pull(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	top := img.Layers[0]
	inRange := func(id uint32) bool { return id >= shift && id < shift+layout.IDCount }
	err = filepath.WalkDir(top, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		st := fi.Sys().(*syscall.Stat_t)
		if !inRange(st.Uid) || !inRange(st.Gid) {
			t.Errorf("%s is owned by %d:%d, outside [%d, %d)", p, st.Uid, st.Gid, shift, shift+layout.IDCount)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	fi, err := os.Lstat(filepath.Join(top, "bin/su"))
	if err != nil {
		t.Fatal(err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	if fi.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 || st.Uid != shift+65534 {
		t.Errorf("bin/su is %v owned by %d: want no setuid bit and the nobody of the range, %d", fi.Mode(), st.Uid, shift+65534)
	}
	if fi, err := os.Lstat(filepath.Join(top, "bin/ok")); err != nil || fi.Mode()&os.ModeSetuid == 0 {
		t.Errorf("bin/ok lost a setuid bit that its owner, inside the range, was entitled to: %v, %v", fi, err)
	}
	// Directories that the layer never listed belong to root of the sandbox.
	for _, d := range []string{"deep", "deep/ly", "deep/ly/nested"} {
		fi, err := os.Lstat(filepath.Join(top, d))
		if err != nil {
			t.Fatal(err)
		}
		st := fi.Sys().(*syscall.Stat_t)
		if st.Uid != shift || st.Gid != shift || fi.Mode().Perm() != 0o755 {
			t.Errorf("%s: owner %d:%d mode %v, want %d:%d 0755", d, st.Uid, st.Gid, fi.Mode().Perm(), shift, shift)
		}
	}
	// The whiteout is the real thing.
	fi, err = os.Lstat(filepath.Join(top, "etc/gone"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeCharDevice == 0 || fi.Sys().(*syscall.Stat_t).Rdev != 0 {
		t.Errorf("etc/gone is %v (rdev %d), want the character device 0:0 that overlayfs reads as a deletion", fi.Mode(), fi.Sys().(*syscall.Stat_t).Rdev)
	}
	var buf [8]byte
	if n, err := unix.Lgetxattr(filepath.Join(top, "opq"), "trusted.overlay.opaque", buf[:]); err != nil || string(buf[:n]) != "y" {
		t.Errorf("opq is not opaque: %q, %v", buf[:max(n, 0)], err)
	}

	// The store itself is closed and root's.
	for _, p := range []string{s.Root, filepath.Join(s.Root, "layers")} {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != 0o700 || fi.Sys().(*syscall.Stat_t).Uid != 0 {
			t.Errorf("%s: %v, %v", p, fi, err)
		}
	}
}

// The fetcher runs as the id base plus 65536, as nobody who could read the
// store, and a root process with no id base does not pull at all.
func TestRootTheFetcherRunsUnderItsOwnId(t *testing.T) {
	asRoot(t)
	stall := make(chan struct{})
	defer close(stall)
	ref, stalled := serve(t, [][]byte{newLayer().add(tar.Header{Typeflag: tar.TypeReg, Name: "f", Mode: 0o644}, "x").bytes()}, stall)

	// Every directory above the store can be entered by anybody, so that what
	// keeps the fetcher's id out is the mode of the store and nothing above
	// it. (t.TempDir makes directories that only root can enter, which would
	// keep every id out whatever the store did.)
	open, err := os.MkdirTemp("", "sandmeter-image-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(open) })
	if err := os.Chmod(open, 0o755); err != nil {
		t.Fatal(err)
	}
	s := &image.Store{Root: filepath.Join(open, "images"), IDShift: shift, Insecure: true}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errc := make(chan error, 1)
	go func() { _, err := s.Pull(ctx, ref); errc <- err }()
	<-stalled

	pids := fetchers(t)
	if len(pids) != 1 {
		t.Fatalf("fetchers: %v", pids)
	}
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pids[0]))
	if err != nil {
		t.Fatal(err)
	}
	fetchID, _, err := layout.ServiceIDs(shift)
	if err != nil {
		t.Fatal(err)
	}
	want := strconv.FormatUint(uint64(fetchID), 10)
	for _, line := range strings.Split(string(status), "\n") {
		for _, key := range []string{"Uid:", "Gid:"} {
			if strings.HasPrefix(line, key) {
				for _, f := range strings.Fields(strings.TrimPrefix(line, key)) {
					if f != want {
						t.Errorf("%s %s: a real, effective or saved id of the fetcher is not %s", key, strings.TrimSpace(line), want)
					}
				}
			}
		}
		if strings.HasPrefix(line, "Groups:") && strings.TrimSpace(strings.TrimPrefix(line, "Groups:")) != "" {
			t.Errorf("the fetcher has supplementary groups: %s", line)
		}
	}
	cancel()
	<-errc

	// It cannot open the store. The same id runs a program that tries, first
	// on the store as it would be if it were open to everybody, to show that
	// the way to it is clear and that the program tells the difference, then
	// on the store as it is.
	canEnter := func() bool {
		cmd := exec.Command("/usr/bin/test", "-x", s.Root)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: fetchID, Gid: fetchID, Groups: []uint32{}}}
		return cmd.Run() == nil
	}
	fi, err := os.Stat(s.Root)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("the store is %v after a pull, want 0700", fi.Mode().Perm())
	}
	if err := os.Chmod(s.Root, 0o755); err != nil {
		t.Fatal(err)
	}
	if !canEnter() {
		t.Fatalf("the id of the fetcher cannot enter %s even with the store open to everybody: the check below would prove nothing", s.Root)
	}
	if err := os.Chmod(s.Root, 0o700); err != nil {
		t.Fatal(err)
	}
	if canEnter() {
		t.Errorf("the id of the fetcher can enter %s", s.Root)
	}

	// With no id base there is no id to run it under, and root does not
	// become the fallback.
	none := &image.Store{Root: filepath.Join(t.TempDir(), "images2"), Insecure: true}
	if _, err := none.Pull(context.Background(), ref); err == nil || !strings.Contains(err.Error(), "id base") {
		t.Errorf("a root pull without an id base: %v", err)
	}
	if left := fetchers(t); len(left) != 0 {
		t.Errorf("fetchers left: %v", left)
	}
}
