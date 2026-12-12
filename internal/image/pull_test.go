package image

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// docs is an image as a registry would hand it over, built by hand so that a
// test can break one part of it.
type docs struct {
	manifest []byte
	config   []byte
	tars     [][]byte
}

func hexOf(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// craft builds the manifest and the configuration of an image of the given
// layer tars for this host. The mutators may change them before they are
// written down: the configuration first, then the manifest.
type crafted struct {
	cfg      map[string]any
	manifest map[string]any
}

func craft(t testing.TB, tars [][]byte, change func(c *crafted)) docs {
	t.Helper()
	var diffs []string
	var layers []map[string]any
	for _, b := range tars {
		diffs = append(diffs, "sha256:"+hexOf(b))
		layers = append(layers, map[string]any{
			"mediaType": "application/vnd.docker.image.rootfs.diff.tar",
			"digest":    "sha256:" + hexOf(b),
			"size":      len(b),
		})
	}
	c := &crafted{
		cfg: map[string]any{
			"os": "linux", "architecture": runtime.GOARCH,
			"config": map[string]any{"Env": []string{"A=1"}, "WorkingDir": "/w"},
			"rootfs": map[string]any{"type": "layers", "diff_ids": diffs},
		},
		manifest: map[string]any{
			"schemaVersion": 2,
			"mediaType":     "application/vnd.docker.distribution.manifest.v2+json",
			"layers":        layers,
		},
	}
	if change != nil {
		change(c)
	}
	cfg, err := json.Marshal(c.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.manifest["config"]; !ok {
		c.manifest["config"] = map[string]any{
			"mediaType": "application/vnd.docker.container.image.v1+json",
			"digest":    "sha256:" + hexOf(cfg),
			"size":      len(cfg),
		}
	}
	m, err := json.Marshal(c.manifest)
	if err != nil {
		t.Fatal(err)
	}
	return docs{manifest: m, config: cfg, tars: tars}
}

// script is the part of a fetcher that a test replaces: it gets the frames
// writer and the commands reader, after the request has been read.
type script func(d docs, cmds *bufio.Reader, out io.Writer) error

// serveAll is a fetcher that behaves.
func serveAll(d docs, cmds *bufio.Reader, out io.Writer) error {
	if err := writeFrame(out, frameManifest, d.manifest); err != nil {
		return err
	}
	if err := writeFrame(out, frameConfig, d.config); err != nil {
		return err
	}
	return serveCommands(d, cmds, out)
}

func serveCommands(d docs, cmds *bufio.Reader, out io.Writer) error {
	for {
		line, err := readLine(cmds, 64)
		if err != nil {
			return err
		}
		verb, arg, _ := strings.Cut(string(line), " ")
		switch verb {
		case cmdEnd:
			return writeFrame(out, frameDone, nil)
		case cmdLayer:
			i, _ := strconv.Atoi(arg)
			if err := serveLayer(out, i, d.tars[i]); err != nil {
				return err
			}
		}
	}
}

func serveLayer(out io.Writer, i int, tar []byte) error {
	var pos [4]byte
	binary.BigEndian.PutUint32(pos[:], uint32(i))
	if err := writeFrame(out, frameLayerStart, pos[:]); err != nil {
		return err
	}
	for len(tar) > 0 {
		n := min(len(tar), 1000)
		if err := writeFrame(out, frameLayerData, tar[:n]); err != nil {
			return err
		}
		tar = tar[n:]
	}
	return writeFrame(out, frameLayerEnd, nil)
}

// scripted starts fetchers that run a script.
type scripted struct {
	d    docs
	run  script
	exit error
	// raw, when it is not nil, is what a program that is no fetcher writes
	// instead of the greeting, or nothing at all when it is empty; the
	// script is not run.
	raw    []byte
	mu     sync.Mutex
	killed int
}

type scriptedFetcher struct {
	s    *scripted
	ctlW *io.PipeWriter
	outR *io.PipeReader
	done chan struct{}
}

func (s *scripted) Spawn(ctx context.Context, cfg SpawnConfig) (Fetcher, error) {
	ctlR, ctlW := io.Pipe()
	outR, outW := io.Pipe()
	f := &scriptedFetcher{s: s, ctlW: ctlW, outR: outR, done: make(chan struct{})}
	go func() {
		defer close(f.done)
		if s.raw != nil {
			if len(s.raw) > 0 {
				outW.Write(s.raw)
			} else {
				// Says nothing at all, until it is killed.
				io.Copy(io.Discard, ctlR)
			}
			outW.CloseWithError(io.EOF)
			return
		}
		if err := writeFrame(outW, frameHello, nil); err != nil {
			outW.CloseWithError(err)
			return
		}
		in := bufio.NewReader(ctlR)
		if _, err := readLine(in, maxRequest); err != nil {
			outW.CloseWithError(err)
			return
		}
		err := s.run(s.d, in, outW)
		outW.CloseWithError(err)
		ctlR.Close()
	}()
	return f, nil
}

func (f *scriptedFetcher) Control() io.WriteCloser { return f.ctlW }
func (f *scriptedFetcher) Output() io.Reader       { return f.outR }
func (f *scriptedFetcher) Wait() error {
	f.ctlW.Close()
	<-f.done
	return f.s.exit
}
func (f *scriptedFetcher) Kill() {
	f.s.mu.Lock()
	f.s.killed++
	f.s.mu.Unlock()
	f.outR.CloseWithError(io.ErrClosedPipe)
	f.ctlW.CloseWithError(io.ErrClosedPipe)
}

func twoLayers(t testing.TB) [][]byte {
	return [][]byte{
		buildTar(t, fileE("a", "one", 0o644)),
		buildTar(t, fileE("b", "two", 0o644)),
	}
}

const pullRef = "registry.example/test/img:v1"

func pullWith(t *testing.T, ref string, sc *scripted) (Image, *Store, error) {
	t.Helper()
	skipAsRoot(t)
	s := &Store{Root: t.TempDir() + "/store", Spawner: sc}
	img, err := s.Pull(context.Background(), ref)
	return img, s, err
}

func TestAWellBehavedFetcherPulls(t *testing.T) {
	d := craft(t, twoLayers(t), nil)
	img, s, err := pullWith(t, pullRef, &scripted{d: d, run: serveAll})
	if err != nil {
		t.Fatal(err)
	}
	if img.Digest != "sha256:"+hexOf(d.manifest) || len(img.Layers) != 2 {
		t.Fatalf("image = %+v", img)
	}
	if got := readFile(t, img.Layers[1]+"/b"); got != "two" {
		t.Errorf("content %q", got)
	}
	if _, err := s.Load(pullRef); err != nil {
		t.Errorf("Load: %v", err)
	}
}

// Every way the fetcher can lie or fail ends the pull with the reason and
// leaves nothing in the store: no temporary tree, no layer, no reference.
func TestWhatTheFetcherSendsIsNotBelieved(t *testing.T) {
	good := craft(t, twoLayers(t), nil)
	pinned := func(d docs) string { return "registry.example/test/img@sha256:" + hexOf(d.manifest) }

	for _, tc := range []struct {
		name string
		ref  string
		sc   *scripted
		want string
	}{
		{
			name: "manifest does not match the digest asked for",
			ref:  "registry.example/test/img@sha256:" + strings.Repeat("0", 64),
			sc:   &scripted{d: good, run: serveAll},
			want: "not the digest",
		},
		{
			name: "manifest matches a digest that was asked for",
			ref:  pinned(good),
			sc:   &scripted{d: good, run: serveAll},
		},
		{
			name: "configuration does not match the manifest",
			ref:  pullRef,
			sc: &scripted{d: good, run: func(d docs, cmds *bufio.Reader, out io.Writer) error {
				d.config = append(bytes.Clone(d.config), ' ')
				return serveAll(d, cmds, out)
			}},
			want: "configuration hashes to",
		},
		{
			name: "layer does not match its diff id",
			ref:  pullRef,
			sc: &scripted{d: good, run: func(d docs, cmds *bufio.Reader, out io.Writer) error {
				d.tars = [][]byte{d.tars[0], buildTar(t, fileE("b", "evil", 0o644))}
				return serveAll(d, cmds, out)
			}},
			want: "diff id",
		},
		{
			name: "manifest over the bound of a frame",
			ref:  pullRef,
			sc: &scripted{d: good, run: func(d docs, cmds *bufio.Reader, out io.Writer) error {
				_, err := out.Write(append([]byte{frameManifest}, binary.BigEndian.AppendUint32(nil, 5<<20)...))
				return err
			}},
			want: "at most",
		},
		{
			name: "a byte that is no frame type",
			ref:  pullRef,
			sc: &scripted{d: good, run: func(d docs, cmds *bufio.Reader, out io.Writer) error {
				_, err := out.Write([]byte{'!', 0, 0, 0, 0})
				return err
			}},
			want: "not a frame type",
		},
		{
			name: "stream ends before the manifest",
			ref:  pullRef,
			sc:   &scripted{d: good, run: func(docs, *bufio.Reader, io.Writer) error { return nil }},
			want: "short",
		},
		{
			name: "stream ends inside a layer",
			ref:  pullRef,
			sc: &scripted{d: good, run: func(d docs, cmds *bufio.Reader, out io.Writer) error {
				if err := writeFrame(out, frameManifest, d.manifest); err != nil {
					return err
				}
				if err := writeFrame(out, frameConfig, d.config); err != nil {
					return err
				}
				if _, err := readLine(cmds, 64); err != nil {
					return err
				}
				var pos [4]byte
				if err := writeFrame(out, frameLayerStart, pos[:]); err != nil {
					return err
				}
				return writeFrame(out, frameLayerData, d.tars[0][:300])
			}},
			want: "short",
		},
		{
			name: "stream ends in the middle of a frame",
			ref:  pullRef,
			sc: &scripted{d: good, run: func(d docs, cmds *bufio.Reader, out io.Writer) error {
				_, err := out.Write(append([]byte{frameManifest}, binary.BigEndian.AppendUint32(nil, 100)...))
				return err
			}},
			want: "short",
		},
		{
			name: "error frame",
			ref:  pullRef,
			sc: &scripted{d: good, run: func(d docs, cmds *bufio.Reader, out io.Writer) error {
				return writeFrame(out, frameError, []byte("the registry said boom"))
			}},
			want: "boom",
		},
		{
			name: "error frame in the middle of a layer",
			ref:  pullRef,
			sc: &scripted{d: good, run: func(d docs, cmds *bufio.Reader, out io.Writer) error {
				if err := writeFrame(out, frameManifest, d.manifest); err != nil {
					return err
				}
				if err := writeFrame(out, frameConfig, d.config); err != nil {
					return err
				}
				if _, err := readLine(cmds, 64); err != nil {
					return err
				}
				var pos [4]byte
				if err := writeFrame(out, frameLayerStart, pos[:]); err != nil {
					return err
				}
				return writeFrame(out, frameError, []byte("blob went away"))
			}},
			want: "blob went away",
		},
		{
			name: "layer count of the configuration differs from the manifest",
			ref:  pullRef,
			sc: &scripted{d: craft(t, twoLayers(t), func(c *crafted) {
				c.cfg["rootfs"] = map[string]any{"type": "layers", "diff_ids": []string{"sha256:" + hexOf([]byte("x"))}}
			}), run: serveAll},
			want: "1 diff ids",
		},
		{
			name: "image for another platform",
			ref:  pullRef,
			sc: &scripted{d: craft(t, twoLayers(t), func(c *crafted) {
				c.cfg["os"], c.cfg["architecture"] = "windows", "s390x"
			}), run: serveAll},
			want: "windows/s390x",
		},
		{
			name: "the wrong layer comes",
			ref:  pullRef,
			sc: &scripted{d: good, run: func(d docs, cmds *bufio.Reader, out io.Writer) error {
				if err := writeFrame(out, frameManifest, d.manifest); err != nil {
					return err
				}
				if err := writeFrame(out, frameConfig, d.config); err != nil {
					return err
				}
				if _, err := readLine(cmds, 64); err != nil {
					return err
				}
				return serveLayer(out, 1, d.tars[1])
			}},
			want: "came for layer",
		},
		{
			name: "data where the manifest is due",
			ref:  pullRef,
			sc: &scripted{d: good, run: func(d docs, cmds *bufio.Reader, out io.Writer) error {
				return writeFrame(out, frameLayerData, []byte("x"))
			}},
			want: "where one of",
		},
		{
			name: "non-zero exit after a clean stream",
			ref:  pullRef,
			sc:   &scripted{d: good, run: serveAll, exit: errors.New("the image fetcher ended: exit status 1")},
			want: "exit status 1",
		},
		{
			name: "manifest of another schema",
			ref:  pullRef,
			sc: &scripted{d: craft(t, twoLayers(t), func(c *crafted) {
				c.manifest["schemaVersion"] = 1
			}), run: serveAll},
			want: "schema version",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			img, s, err := pullWith(t, tc.ref, tc.sc)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("Pull = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Pull = %+v, %v; want an error with %q", img, err, tc.want)
			}
			if left := tempTrees(t, s); len(left) != 0 {
				t.Errorf("temporary trees left: %v", left)
			}
			if _, err := s.Load(tc.ref); err == nil {
				t.Error("a failed pull was recorded")
			}
		})
	}
}

func TestAFailedPullKillsTheFetcher(t *testing.T) {
	d := craft(t, twoLayers(t), nil)
	sc := &scripted{d: d, run: func(d docs, cmds *bufio.Reader, out io.Writer) error {
		return writeFrame(out, frameError, []byte("no"))
	}}
	if _, _, err := pullWith(t, pullRef, sc); err == nil {
		t.Fatal("Pull succeeded")
	}
	if sc.killed == 0 {
		t.Error("the fetcher was not killed after the pull failed")
	}
}

func TestAStreamLongerThanItCanBeIsCut(t *testing.T) {
	tars := [][]byte{buildTar(t, fileE("a", "one", 0o644))}
	d := craft(t, tars, nil)
	sc := &scripted{d: d, run: func(d docs, cmds *bufio.Reader, out io.Writer) error {
		if err := writeFrame(out, frameManifest, d.manifest); err != nil {
			return err
		}
		if err := writeFrame(out, frameConfig, d.config); err != nil {
			return err
		}
		if _, err := readLine(cmds, 64); err != nil {
			return err
		}
		var pos [4]byte
		if err := writeFrame(out, frameLayerStart, pos[:]); err != nil {
			return err
		}
		// A valid archive, then zeros that never stop: what a tar reader
		// leaves unread after the end blocks.
		if err := writeFrame(out, frameLayerData, d.tars[0]); err != nil {
			return err
		}
		zeros := make([]byte, maxDataFrame)
		for range 100 {
			if err := writeFrame(out, frameLayerData, zeros); err != nil {
				return err
			}
		}
		return writeFrame(out, frameLayerEnd, nil)
	}}
	skipAsRoot(t)
	s := &Store{Root: t.TempDir() + "/store", Spawner: sc, Limits: Limits{MaxLayerBytes: 1000}}
	_, err := s.Pull(context.Background(), pullRef)
	if err == nil || !strings.Contains(err.Error(), "longer") {
		t.Fatalf("Pull = %v", err)
	}
	if left := tempTrees(t, s); len(left) != 0 {
		t.Errorf("temporary trees left: %v", left)
	}
}

func TestVerifyImage(t *testing.T) {
	d := craft(t, twoLayers(t), nil)
	ref, err := ParseReference(pullRef)
	if err != nil {
		t.Fatal(err)
	}
	lim := Limits{}.withDefaults()
	if _, err := verifyImage(ref, nil, d.manifest, d.config, lim, runtime.GOARCH); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		mutate func(c *crafted)
		want   string
	}{
		"no layers": {func(c *crafted) {
			c.cfg["rootfs"] = map[string]any{"type": "layers", "diff_ids": []string{}}
			c.manifest["layers"] = []any{}
		}, "0 layers"},
		"bad layer digest": {func(c *crafted) {
			c.manifest["layers"] = []any{map[string]any{"digest": "sha256:xyz", "size": 1}}
			c.cfg["rootfs"] = map[string]any{"type": "layers", "diff_ids": []string{"sha256:" + hexOf(nil)}}
		}, "layer 0"},
		"negative size": {func(c *crafted) {
			c.manifest["layers"] = []any{map[string]any{"digest": "sha256:" + hexOf(nil), "size": -1}}
			c.cfg["rootfs"] = map[string]any{"type": "layers", "diff_ids": []string{"sha256:" + hexOf(nil)}}
		}, "negative"},
		"bad diff id": {func(c *crafted) {
			c.cfg["rootfs"] = map[string]any{"type": "layers", "diff_ids": []string{"sha256:../..", "sha256:" + hexOf(nil)}}
		}, "diff id 0"},
		"rootfs type": {func(c *crafted) {
			c.cfg["rootfs"] = map[string]any{"type": "other", "diff_ids": c.cfg["rootfs"].(map[string]any)["diff_ids"]}
		}, "type"},
		"wrong architecture": {func(c *crafted) { c.cfg["architecture"] = "mips" }, "linux/mips"},
	} {
		d := craft(t, twoLayers(t), tc.mutate)
		_, err := verifyImage(ref, nil, d.manifest, d.config, lim, runtime.GOARCH)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	// A configuration whose length is not the one the manifest gives.
	bad := craft(t, twoLayers(t), func(c *crafted) {
		cfg, _ := json.Marshal(c.cfg)
		c.manifest["config"] = map[string]any{"digest": "sha256:" + hexOf(cfg), "size": len(cfg) + 1}
	})
	if _, err := verifyImage(ref, nil, bad.manifest, bad.config, lim, runtime.GOARCH); err == nil || !strings.Contains(err.Error(), "bytes") {
		t.Errorf("a wrong configuration size: %v", err)
	}
	// More layers than the limit.
	if _, err := verifyImage(ref, nil, d.manifest, d.config, Limits{MaxLayers: 1}.withDefaults(), runtime.GOARCH); err == nil {
		t.Error("two layers under a limit of one")
	}
	// An index that lists another manifest for this platform.
	idx, _ := json.Marshal(map[string]any{"manifests": []any{map[string]any{
		"digest": "sha256:" + hexOf([]byte("other")), "platform": map[string]any{"os": "linux", "architecture": runtime.GOARCH}}}})
	if _, err := verifyImage(ref, idx, d.manifest, d.config, lim, runtime.GOARCH); err == nil || !strings.Contains(err.Error(), "not one the index lists") {
		t.Errorf("a manifest the index does not list: %v", err)
	}
	// Listed for another platform.
	idx, _ = json.Marshal(map[string]any{"manifests": []any{map[string]any{
		"digest": "sha256:" + hexOf(d.manifest), "platform": map[string]any{"os": "windows", "architecture": runtime.GOARCH}}}})
	if _, err := verifyImage(ref, idx, d.manifest, d.config, lim, runtime.GOARCH); err == nil {
		t.Error("a manifest listed for another system")
	}
	// An index under a digest that was not asked for.
	pinned, _ := ParseReference("registry.example/test/img@sha256:" + strings.Repeat("1", 64))
	idx, _ = json.Marshal(map[string]any{"manifests": []any{map[string]any{
		"digest": "sha256:" + hexOf(d.manifest), "platform": map[string]any{"os": "linux", "architecture": runtime.GOARCH}}}})
	if _, err := verifyImage(pinned, idx, d.manifest, d.config, lim, runtime.GOARCH); err == nil || !strings.Contains(err.Error(), "index of digest") {
		t.Errorf("an index of another digest: %v", err)
	}
	// The same index under the digest of its bytes.
	pinned, _ = ParseReference("registry.example/test/img@sha256:" + hexOf(idx))
	v, err := verifyImage(pinned, idx, d.manifest, d.config, lim, runtime.GOARCH)
	if err != nil || v.indexDigest != "sha256:"+hexOf(idx) {
		t.Errorf("an index under its own digest: %+v, %v", v, err)
	}
}

func TestACorruptDocumentIsAnErrorNotAPanic(t *testing.T) {
	ref, _ := ParseReference(pullRef)
	lim := Limits{}.withDefaults()
	for _, doc := range []string{"", "null", "[]", "{", `{"schemaVersion":2}`, `{"schemaVersion":2,"layers":[{}]}`, strings.Repeat("[", 1000)} {
		if _, err := verifyImage(ref, nil, []byte(doc), []byte(doc), lim, runtime.GOARCH); err == nil {
			t.Errorf("%q was accepted", clip(doc))
		}
	}
}
