package image

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"

	"github.com/camilbenameur/sandmeter/internal/layout"
)

func TestPullAndLoad(t *testing.T) {
	ref := pushTestImage(t)
	s, _ := newTestStore(t)

	img, err := s.Pull(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	if len(img.Layers) != 2 || !strings.HasPrefix(img.Digest, "sha256:") || img.Platform != "linux/"+runtime.GOARCH || len(img.DiffIDs) != 2 {
		t.Fatalf("image = %+v", img)
	}
	if img.Ref != ref {
		t.Fatalf("Ref = %q, want the reference that was asked for, %q", img.Ref, ref)
	}
	if !img.FetchUnfiltered {
		t.Error("the pull ran with no filter and did not say so")
	}
	if img.Config.WorkingDir != "/work" || img.Config.User != "1000" || img.Config.Entrypoint[0] != "/bin/sh" || img.Config.Env[0] != "A=1" {
		t.Fatalf("config = %+v", img.Config)
	}
	for _, d := range img.Layers {
		if !filepath.IsAbs(d) {
			t.Fatalf("layer dir %q is not absolute", d)
		}
	}
	if got := readFile(t, filepath.Join(img.Layers[0], "etc/os")); got != "one" {
		t.Fatalf("bottom layer content = %q", got)
	}
	if got := readFile(t, filepath.Join(img.Layers[1], "etc/os")); got != "two" {
		t.Fatalf("top layer content = %q", got)
	}
	if len(img.Extracted) != 2 || img.Extracted[0].Entries == 0 || img.Extracted[0].Bytes == 0 {
		t.Errorf("Extracted = %+v", img.Extracted)
	}
	if os.Geteuid() != 0 {
		// Unprivileged pulls record whiteouts in the marker instead.
		m, err := s.readMarker(img.Layers[1])
		if err != nil || len(m.WhiteoutPaths) != 1 || m.WhiteoutPaths[0] != "etc/old" {
			t.Fatalf("marker = %+v, err %v", m, err)
		}
	}

	byRef, err := s.Load(ref)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseReference(ref)
	if err != nil {
		t.Fatal(err)
	}
	underName := parsed.Name() + "@" + img.Digest
	byDigest, err := s.Load(underName)
	if err != nil {
		t.Fatal(err)
	}
	if byRef.Digest != img.Digest || byDigest.Digest != img.Digest || len(byRef.Layers) != 2 || byRef.Ref != ref {
		t.Fatalf("Load mismatch: %+v / %+v", byRef, byDigest)
	}
	if byDigest.Ref != underName {
		t.Errorf("a Load by digest reports the reference %q, not the one it was given", byDigest.Ref)
	}
}

// What an operator pulled under one name is not usable under another by
// whoever knows its digest: the rules of who may use an image are written
// over names, and the digest of a public image is no secret.
func TestADigestIsNotLookedUpUnderAnotherName(t *testing.T) {
	ref := pushTestImage(t)
	s, _ := newTestStore(t)
	img, err := s.Pull(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseReference(ref)
	if err != nil {
		t.Fatal(err)
	}
	for _, other := range []string{
		"docker.io/library/other@" + img.Digest,
		parsed.Registry + "/test/other@" + img.Digest,
		parsed.Registry + "/test/img-2@" + img.Digest,
		parsed.Name() + "x@" + img.Digest,
	} {
		got, err := s.Load(other)
		if !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("Load(%s) = %+v, %v; want the image to be unknown under that name", other, got, err)
		}
	}
	// Under its own name, the digest finds it, and the name is the one asked.
	got, err := s.Load(parsed.Name() + "@" + img.Digest)
	if err != nil || got.Digest != img.Digest {
		t.Fatalf("Load under its own name = %+v, %v", got, err)
	}
}

// A digest of an index that listed the image is found under the name that
// was pulled, as the manifest's is.
func TestTheDigestOfTheIndexIsFoundUnderItsName(t *testing.T) {
	tr := newRegistry(t)
	img := makeImage(t, tarLayer(t, fileE("a", "a", 0o644)))
	idx := mutate.AppendManifests(empty.Index, mutate.IndexAddendum{
		Add:        img,
		Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: runtime.GOARCH}},
	})
	ref := tr.push(t, "test/idx", "v1", idx)
	s, _ := newTestStore(t)
	pulled, err := s.Pull(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	if pulled.IndexDigest == "" {
		t.Fatal("the pull of an index recorded no index digest")
	}
	parsed, _ := ParseReference(ref)
	for _, d := range []string{pulled.IndexDigest, pulled.Digest} {
		if _, err := s.Load(parsed.Name() + "@" + d); err != nil {
			t.Errorf("Load by %s: %v", d, err)
		}
	}
	if _, err := s.Load(parsed.Registry + "/test/else@" + pulled.IndexDigest); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the index digest under another name: %v", err)
	}
}

func TestPullReusesLayers(t *testing.T) {
	ref := pushTestImage(t)
	s, sp := newTestStore(t)
	img, err := s.Pull(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	// A file added to a cached layer survives a second pull only if the layer
	// was not extracted again.
	sentinel := filepath.Join(img.Layers[0], "sentinel")
	if err := os.WriteFile(sentinel, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	again, err := s.Pull(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(sentinel); err != nil {
		t.Fatalf("cached layer was extracted again: %v", err)
	}
	if len(again.Extracted) != 0 {
		t.Errorf("a second pull extracted %+v", again.Extracted)
	}
	if sp.spawned != 2 {
		t.Errorf("%d fetchers started for two pulls", sp.spawned)
	}
	if left := tempTrees(t, s); len(left) != 0 {
		t.Fatalf("temp dirs left behind: %v", left)
	}
}

// tempTrees lists the temporary layer trees under the store.
func tempTrees(t *testing.T, s *Store) []string {
	t.Helper()
	left, err := filepath.Glob(filepath.Join(s.Root, "layers", "*", ".tmp-*"))
	if err != nil {
		t.Fatal(err)
	}
	return left
}

func TestPullReextractsIncompleteLayer(t *testing.T) {
	ref := pushTestImage(t)
	s, _ := newTestStore(t)
	img, err := s.Pull(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a crash between the rename and the marker write.
	if err := os.Remove(img.Layers[0] + ".complete"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(ref); !errors.Is(err, ErrPullAgain) {
		t.Fatalf("Load accepted a layer without its marker: %v", err)
	}
	if _, err := s.Pull(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(ref); err != nil {
		t.Fatalf("Load after repair: %v", err)
	}
}

func TestLoadErrors(t *testing.T) {
	s, _ := newTestStore(t)
	if _, err := s.Load("nope:latest"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("unknown ref: %v", err)
	}
	if _, err := s.Load("x@sha256:../../etc/passwd"); err == nil {
		t.Fatal("bad digest accepted")
	}
	if _, err := s.Load("x@sha256:" + strings.Repeat("0", 64)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("unknown digest: %v", err)
	}
	ref := pushTestImage(t)
	img, err := s.Pull(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(img.Layers[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(ref); !errors.Is(err, ErrPullAgain) || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("missing layer: %v", err)
	}
}

// A layer is owned by the ids of the base it was extracted for. A store used
// with another base says so once and pulls again, and what was extracted for
// the first base is left as it was.
func TestLoadWithAnotherIDBaseSaysPullAgain(t *testing.T) {
	ref := pushTestImage(t)
	s, _ := newTestStore(t)
	s.IDShift = 100000
	first, err := s.Pull(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	other := &Store{Root: s.Root, IDShift: 200000, Spawner: s.Spawner, Insecure: true}
	_, err = other.Load(ref)
	if !errors.Is(err, ErrPullAgain) || !strings.Contains(err.Error(), "100000") || !strings.Contains(err.Error(), "200000") {
		t.Fatalf("Load under another base: %v", err)
	}
	second, err := other.Pull(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	if second.Layers[0] == first.Layers[0] {
		t.Fatalf("both bases use %s", second.Layers[0])
	}
	if _, err := other.Load(ref); err != nil {
		t.Fatalf("Load after the second pull: %v", err)
	}
	if got, err := s.Load(ref); err != nil || got.Layers[0] != first.Layers[0] {
		t.Fatalf("the first base lost its layers: %+v, %v", got, err)
	}
}

func TestTwoTagsOfOneImageLoadWithTheirOwnReference(t *testing.T) {
	tr := newRegistry(t)
	img := makeImage(t, tarLayer(t, fileE("a", "x", 0o644)))
	v1ref := tr.push(t, "test/img", "v1", img)
	v2ref := tr.push(t, "test/img", "v2", img)
	s, _ := newTestStore(t)
	a, err := s.Pull(context.Background(), v1ref)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Pull(context.Background(), v2ref)
	if err != nil {
		t.Fatal(err)
	}
	if a.Digest != b.Digest {
		t.Fatalf("digests differ: %s %s", a.Digest, b.Digest)
	}
	for ref, want := range map[string]string{v1ref: v1ref, v2ref: v2ref} {
		got, err := s.Load(ref)
		if err != nil || got.Ref != want {
			t.Errorf("Load(%s) = %q, %v; want the reference %q", ref, got.Ref, err, want)
		}
	}
	// The file kept for the digest holds no reference.
	data, err := os.ReadFile(filepath.Join(s.Root, "images", strings.TrimPrefix(a.Digest, "sha256:")+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "v1") || strings.Contains(string(data), "v2") || strings.Contains(string(data), tr.host) {
		t.Errorf("the image file names a reference:\n%s", data)
	}
	list, err := s.List()
	if err != nil || len(list) != 1 || len(list[0].Refs) != 2 {
		t.Errorf("List = %+v, %v", list, err)
	}
}

func TestALayerThatAnImageStacksTwiceIsListedOnce(t *testing.T) {
	tr := newRegistry(t)
	a := tarLayer(t, fileE("a", "a", 0o644))
	e := tarLayer(t, fileE("e", "e", 0o644))
	b := tarLayer(t, fileE("b", "b", 0o644))
	ref := tr.push(t, "test/dup", "v1", makeImage(t, a, e, b, e))
	s, _ := newTestStore(t)
	img, err := s.Pull(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	if len(img.DiffIDs) != 4 {
		t.Fatalf("DiffIDs = %v", img.DiffIDs)
	}
	if len(img.Layers) != 3 {
		t.Fatalf("Layers = %v, want three distinct directories", img.Layers)
	}
	want := []string{"a", "b", "e"}
	for i, dir := range img.Layers {
		if _, err := os.Stat(filepath.Join(dir, want[i])); err != nil {
			t.Errorf("layer %d (%s) lacks %s: the order is not A, B, E", i, dir, want[i])
		}
	}
	if len(img.Extracted) != 3 {
		t.Errorf("%d layers extracted for three distinct ones", len(img.Extracted))
	}
	again, err := s.Load(ref)
	if err != nil || len(again.Layers) != 3 {
		t.Fatalf("Load = %+v, %v", again, err)
	}
}

func TestAnImageForAnotherPlatformIsRefused(t *testing.T) {
	tr := newRegistry(t)
	img := forPlatform(t, makeImage(t, tarLayer(t, fileE("a", "x", 0o644))), "windows", "s390x")
	ref := tr.push(t, "test/win", "v1", img)
	s, _ := newTestStore(t)
	_, err := s.Pull(context.Background(), ref)
	if err == nil || !strings.Contains(err.Error(), "windows/s390x") || !strings.Contains(err.Error(), "linux/"+runtime.GOARCH) {
		t.Fatalf("Pull = %v, want a refusal naming both platforms", err)
	}
	if len(tempTrees(t, s)) != 0 {
		t.Error("a refused image left a temporary tree")
	}
	if _, err := s.Load(ref); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a refused image was recorded: %v", err)
	}
}

func TestAnIndexResolvesToThisPlatform(t *testing.T) {
	tr := newRegistry(t)
	host := makeImage(t, tarLayer(t, fileE("which", "host", 0o644)))
	otherArch := "arm64"
	if runtime.GOARCH == "arm64" {
		otherArch = "amd64"
	}
	other := forPlatform(t, makeImage(t, tarLayer(t, fileE("which", "other", 0o644))), "linux", otherArch)
	win := forPlatform(t, makeImage(t, tarLayer(t, fileE("which", "win", 0o644))), "windows", "amd64")
	idx := mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: other, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: otherArch}}},
		mutate.IndexAddendum{Add: win, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "windows", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: host, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: runtime.GOARCH}}},
	)
	ref := tr.push(t, "test/multi", "v1", idx)
	idxDigest, err := idx.Digest()
	if err != nil {
		t.Fatal(err)
	}
	hostDigest, err := host.Digest()
	if err != nil {
		t.Fatal(err)
	}

	s, _ := newTestStore(t)
	img, err := s.Pull(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, filepath.Join(img.Layers[0], "which")); got != "host" {
		t.Fatalf("the image has the content %q", got)
	}
	if img.Digest != hostDigest.String() || img.IndexDigest != idxDigest.String() {
		t.Errorf("digest %s, index %s; want %s and %s", img.Digest, img.IndexDigest, hostDigest, idxDigest)
	}

	// A reference pinned by the digest of the index works, and by that of
	// another index does not.
	pinned := tr.host + "/test/multi@" + idxDigest.String()
	s2, _ := newTestStore(t)
	if got, err := s2.Pull(context.Background(), pinned); err != nil || got.Digest != hostDigest.String() {
		t.Fatalf("pull by the digest of the index: %+v, %v", got, err)
	}
	if got, err := s2.Load(pinned); err != nil || got.Digest != hostDigest.String() {
		t.Fatalf("load by the digest of the index: %+v, %v", got, err)
	}
	wrong := tr.host + "/test/multi@sha256:" + strings.Repeat("0", 64)
	if _, err := s2.Pull(context.Background(), wrong); err == nil {
		t.Fatal("a digest that matches nothing was pulled")
	}
}

func TestDamagedRefsAreMovedAside(t *testing.T) {
	for name, content := range map[string]string{"empty": "", "not json": "{{{", "wrong type": "[1,2]", "null": "null"} {
		t.Run(name, func(t *testing.T) {
			ref := pushTestImage(t)
			s, _ := newTestStore(t)
			if _, err := s.Pull(context.Background(), ref); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(s.Root, "refs.json"), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			// Reading goes on with what it can.
			if _, err := s.Load(ref); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("Load with damaged refs: %v", err)
			}
			if _, err := s.Pull(context.Background(), ref); err != nil {
				t.Fatalf("Pull with damaged refs: %v", err)
			}
			if _, err := s.Load(ref); err != nil {
				t.Fatalf("Load after the pull: %v", err)
			}
			aside, _ := filepath.Glob(filepath.Join(s.Root, "refs.json.corrupt-*"))
			if len(aside) != 1 {
				t.Fatalf("moved aside: %v", aside)
			}
			if got := readFile(t, aside[0]); got != content {
				t.Errorf("the damaged file was changed: %q", got)
			}
		})
	}
}

func TestStoreDirectoriesAreClosed(t *testing.T) {
	ref := pushTestImage(t)
	s, _ := newTestStore(t)
	// Whatever the umask of the process.
	old := umaskSet(0)
	defer umaskSet(old)
	img, err := s.Pull(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	var wrong []string
	err = filepath.WalkDir(s.Root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		// What a layer holds is the image's own.
		for _, l := range img.Layers {
			if p == l || strings.HasPrefix(p, l+string(filepath.Separator)) {
				return filepath.SkipDir
			}
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if fi.IsDir() && fi.Mode().Perm() != 0o700 || fi.Mode().IsRegular() && fi.Mode().Perm()&0o077 != 0 {
			wrong = append(wrong, fmt.Sprintf("%s %v", p, fi.Mode()))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(wrong) != 0 {
		t.Errorf("modes that are not 0700 for a directory and closed for a file:\n%s", strings.Join(wrong, "\n"))
	}
	if v, err := layout.ReadFormat(s.Root, layout.StoreImages); err != nil || v != layout.CurrentFormat(layout.StoreImages) {
		t.Errorf("format = %d, %v", v, err)
	}
}

func TestAWideStoreRootIsNarrowedAndAForeignOneRefused(t *testing.T) {
	s, _ := newTestStore(t)
	if err := os.MkdirAll(s.Root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(s.Root, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load("alpine"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	if fi, err := os.Stat(s.Root); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("root = %v, %v", fi.Mode(), err)
	}

	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(s.Root, link); err != nil {
		t.Fatal(err)
	}
	linked := &Store{Root: link}
	if _, err := linked.Load("alpine"); !errors.Is(err, layout.ErrUnsafeDir) {
		t.Fatalf("a symbolic link as the root: %v", err)
	}
}

func TestARelativeRootIsMadeAbsolute(t *testing.T) {
	dir := t.TempDir()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(old)
	ref := pushTestImage(t)
	skipAsRoot(t)
	s := &Store{Root: "relative-store", Spawner: newProcSpawner(), Insecure: true}
	img, err := s.Pull(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	// The store stays where it was opened when the process moves.
	if err := os.Chdir(old); err != nil {
		t.Fatal(err)
	}
	want, _ := filepath.EvalSymlinks(dir)
	got, _ := filepath.EvalSymlinks(filepath.Dir(img.Layers[0]))
	if !filepath.IsAbs(img.Layers[0]) || !strings.HasPrefix(got, want) {
		t.Fatalf("layers %v are not under %s", img.Layers, dir)
	}
	if _, err := s.Load(ref); err != nil {
		t.Fatalf("Load after a change of directory: %v", err)
	}
}

func TestANewerStoreFormatIsRefused(t *testing.T) {
	s, _ := newTestStore(t)
	if err := os.MkdirAll(s.Root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.Root, layout.FormatFile), []byte("images 99\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := s.Pull(context.Background(), "127.0.0.1:1/a:b")
	if !errors.Is(err, layout.ErrNewerFormat) {
		t.Fatalf("Pull = %v", err)
	}
	if _, err := s.Load("127.0.0.1:1/a:b"); !errors.Is(err, layout.ErrNewerFormat) {
		t.Fatalf("Load = %v", err)
	}
}

func TestAStoreOfTheFirstReleaseIsDiscardedWithAMessage(t *testing.T) {
	s, _ := newTestStore(t)
	old := filepath.Join(s.Root, "layers", "sha256", strings.Repeat("a", 64))
	if err := os.MkdirAll(old, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.Root, "refs.json"), []byte(`{"x":"sha256:`+strings.Repeat("b", 64)+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	ref := pushTestImage(t)
	if _, err := s.Pull(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the earlier layer is still there: %v", err)
	}
	if _, err := s.Load("x"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the earlier reference is still there: %v", err)
	}
}

func TestEightConcurrentPullsFetchEachLayerOnce(t *testing.T) {
	tr := newRegistry(t)
	a := tarLayer(t, fileE("a", strings.Repeat("a", 100000), 0o644))
	b := tarLayer(t, fileE("b", strings.Repeat("b", 100000), 0o644))
	ref := tr.push(t, "test/conc", "v1", makeImage(t, a, b))
	s, sp := newTestStore(t)

	var wg sync.WaitGroup
	errs := make([]error, 8)
	imgs := make([]Image, 8)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			imgs[i], errs[i] = s.Pull(context.Background(), ref)
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("pull %d: %v", i, err)
		}
		if imgs[i].Digest != imgs[0].Digest || imgs[i].Layers[0] != imgs[0].Layers[0] {
			t.Errorf("pull %d got another image: %+v", i, imgs[i])
		}
	}
	for _, l := range []v1.Layer{a, b} {
		d, err := l.Digest()
		if err != nil {
			t.Fatal(err)
		}
		if n := tr.blobCount(d.Hex); n != 1 {
			t.Errorf("layer %s was downloaded %d times by eight pulls", d.Hex[:12], n)
		}
	}
	extracted := 0
	for _, img := range imgs {
		extracted += len(img.Extracted)
	}
	if extracted != 2 {
		t.Errorf("%d layer extractions for two layers", extracted)
	}
	if sp.spawned != 8 {
		t.Errorf("%d fetchers for eight pulls", sp.spawned)
	}
	if left := tempTrees(t, s); len(left) != 0 {
		t.Errorf("temporary trees left: %v", left)
	}
}

func TestConcurrentPullsOfDifferentImagesKeepAllTheirReferences(t *testing.T) {
	tr := newRegistry(t)
	var refs []string
	for i := range 6 {
		refs = append(refs, tr.push(t, fmt.Sprintf("test/img%d", i), "v1", makeImage(t, tarLayer(t, fileE("f", fmt.Sprint(i), 0o644)))))
	}
	s, _ := newTestStore(t)
	// Two stores on one directory stand for two processes: their mutexes
	// are not shared, the lock files are.
	other := &Store{Root: s.Root, Spawner: s.Spawner, Insecure: true}
	var wg sync.WaitGroup
	for i, ref := range refs {
		store := s
		if i%2 == 1 {
			store = other
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := store.Pull(context.Background(), ref); err != nil {
				t.Errorf("pull %s: %v", ref, err)
			}
		}()
	}
	wg.Wait()
	for _, ref := range refs {
		if _, err := s.Load(ref); err != nil {
			t.Errorf("a reference was lost: %v", err)
		}
	}
}

func TestSweepRemovesOldTemporaryTreesOnly(t *testing.T) {
	ref := pushTestImage(t)
	s, _ := newTestStore(t)
	if _, err := s.Pull(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	base := s.baseDir(s.root)
	oldTree := filepath.Join(base, ".tmp-old")
	young := filepath.Join(base, ".tmp-young")
	for _, d := range []string{oldTree, young} {
		// A directory that its owner cannot enter, with something in it.
		if err := os.MkdirAll(filepath.Join(d, "locked", "inner"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(d, "locked"), 0); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(young, "locked"), 0o700) })
	past := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(oldTree, past, past); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(base, "sha256", "stale.lock")
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(lock, past, past); err != nil {
		t.Fatal(err)
	}

	if _, err := s.Pull(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(oldTree); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a temporary tree of two hours ago is still there: %v", err)
	}
	if _, err := os.Lstat(young); err != nil {
		t.Errorf("a young temporary tree was removed: %v", err)
	}
	if _, err := os.Lstat(lock); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a stale lock file is still there: %v", err)
	}
	// The locks of the layers in use survive: they are young.
	if m, _ := filepath.Glob(filepath.Join(base, "sha256", "*.complete")); len(m) != 2 {
		t.Errorf("markers = %v", m)
	}
}

func TestLimitsStopAPull(t *testing.T) {
	tr := newRegistry(t)
	ref := tr.push(t, "test/lim", "v1", makeImage(t,
		tarLayer(t, fileE("a", "a", 0o644)),
		tarLayer(t, fileE("b", "b", 0o644)),
		tarLayer(t, fileE("c", strings.Repeat("c", 10000), 0o644)),
	))
	for name, tc := range map[string]struct {
		lim  Limits
		want string
	}{
		"layers":     {Limits{MaxLayers: 2}, "3 layers"},
		"layer size": {Limits{MaxLayerBytes: 100}, "limit"},
		"image size": {Limits{MaxImageBytes: 5000}, "limit"},
		"free space": {Limits{MinFreeBytes: 1 << 60}, "free space"},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := newTestStore(t)
			s.Limits = tc.lim
			_, err := s.Pull(context.Background(), ref)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("the defaults refused it: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Pull = %v, want an error with %q", err, tc.want)
			}
			if left := tempTrees(t, s); len(left) != 0 {
				t.Errorf("temporary trees left: %v", left)
			}
			if _, err := s.Load(ref); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("a refused image was recorded: %v", err)
			}
		})
	}
}

// The bound on distinct layers is that of what gets mounted: a layer that an
// image stacks twice counts once, and a refused image costs no layer.
func TestStackedLayersAreCountedOnce(t *testing.T) {
	tr := newRegistry(t)
	a := tarLayer(t, fileE("a", "a", 0o644))
	ref := tr.push(t, "test/stacked", "v1", makeImage(t, a, tarLayer(t, fileE("b", "b", 0o644)), a))

	s, _ := newTestStore(t)
	s.Limits.MaxStackedLayers = 1
	if _, err := s.Pull(context.Background(), ref); err == nil || !strings.Contains(err.Error(), "2 distinct layers") {
		t.Fatalf("Pull = %v, want the image refused for its 2 distinct layers", err)
	}
	if n := tr.totalBlobs(); n != 1 {
		t.Errorf("%d blobs were downloaded, want the configuration only", n)
	}

	s.Limits.MaxStackedLayers = 2
	img, err := s.Pull(context.Background(), ref)
	if err != nil {
		t.Fatalf("3 layers, 2 of them distinct: %v", err)
	}
	if len(img.Layers) != 2 {
		t.Errorf("%d layers to mount, want 2", len(img.Layers))
	}
}

func TestTheSpaceIsCheckedBeforeAnythingIsDownloaded(t *testing.T) {
	tr := newRegistry(t)
	ref := tr.push(t, "test/space", "v1", makeImage(t, tarLayer(t, fileE("a", "a", 0o644))))
	s, _ := newTestStore(t)
	s.Limits.MinFreeBytes = 1 << 60
	if _, err := s.Pull(context.Background(), ref); err == nil || !strings.Contains(err.Error(), "free space") {
		t.Fatalf("Pull = %v", err)
	}
	if n := tr.totalBlobs(); n != 1 {
		// The configuration is a blob; the layer is not downloaded.
		t.Errorf("%d blobs were downloaded, want the configuration only", n)
	}
}

func TestListReportsWhatTheStoreHolds(t *testing.T) {
	ref := pushTestImage(t)
	s, _ := newTestStore(t)
	s.IDShift = 123456
	if got, err := s.List(); err != nil || len(got) != 0 {
		t.Fatalf("an empty store lists %+v, %v", got, err)
	}
	img, err := s.Pull(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	list, err := s.List()
	if err != nil || len(list) != 1 {
		t.Fatalf("List = %+v, %v", list, err)
	}
	got := list[0]
	if got.Digest != img.Digest || got.Layers != 2 || got.IDBase != 123456 || !got.Usable || got.Bytes == 0 || got.Refs[0] != ref || got.Platform != img.Platform {
		t.Errorf("List = %+v", got)
	}
	other := &Store{Root: s.Root, IDShift: 7}
	list, err = other.List()
	if err != nil || len(list) != 1 || list[0].Usable || list[0].Bytes != 0 {
		t.Errorf("List under another base = %+v, %v", list, err)
	}
}

func TestPullRefusesPlainHTTPUnlessTold(t *testing.T) {
	ref := pushTestImage(t)
	s, _ := newTestStore(t)
	s.Insecure = false
	_, err := s.Pull(context.Background(), ref)
	if !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "plain HTTP") {
		t.Fatalf("Pull = %v", err)
	}
	if _, serr := os.Stat(s.Root); !errors.Is(serr, fs.ErrNotExist) {
		t.Errorf("a refused pull created the store: %v", serr)
	}
}

func TestMarkerRecordsHowTheLayerWasBuilt(t *testing.T) {
	ref := pushTestImage(t)
	s, _ := newTestStore(t)
	s.IDShift = 100000
	img, err := s.Pull(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(img.Layers[0] + ".complete")
	if err != nil {
		t.Fatal(err)
	}
	var m layerMarker
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	if m.Format != markerFormat || m.IDBase != 100000 || m.IDRange != layout.IDCount || m.Entries == 0 || m.Bytes == 0 {
		t.Errorf("marker = %+v", m)
	}
	if fi, err := os.Stat(img.Layers[0] + ".complete"); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("marker mode = %v, %v", fi.Mode(), err)
	}
}

func TestACancelledPullStopsAndLeavesNothing(t *testing.T) {
	ref := pushTestImage(t)
	s, _ := newTestStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Pull(ctx, ref); err == nil {
		t.Fatal("a cancelled pull succeeded")
	}
	if left := tempTrees(t, s); len(left) != 0 {
		t.Errorf("temporary trees left: %v", left)
	}
}
