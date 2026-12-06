//go:build network

package image

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/layout"
)

// The pinned default image is pulled from the registry it lives on, through
// the fetcher (the test binary answers to the hidden entry point: see
// TestMain), without privileges, and verified against the digest in its
// reference.
func TestPullDefaultImage(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	s := &Store{Root: filepath.Join(t.TempDir(), "store")}
	img, err := s.Pull(ctx, layout.DefaultImage)
	if err != nil {
		t.Fatal(err)
	}
	if len(img.Layers) == 0 || img.Platform != "linux/"+runtime.GOARCH {
		t.Fatalf("image = %+v", img)
	}
	if !strings.HasSuffix(layout.DefaultImage, img.IndexDigest) {
		t.Errorf("the reference is pinned by the index %s, the image says %s", layout.DefaultImage, img.IndexDigest)
	}
	top := img.Layers[len(img.Layers)-1]
	for _, p := range []string{"bin/busybox", "etc/os-release"} {
		if _, err := os.Lstat(filepath.Join(top, p)); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	if _, err := s.Load(layout.DefaultImage); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if left := fetchersLeft(); len(left) != 0 {
		t.Errorf("fetchers left behind: %v", left)
	}
}

// fetchersLeft lists the processes of this one that are fetchers.
func fetchersLeft() []string {
	ents, _ := os.ReadDir("/proc")
	var out []string
	for _, e := range ents {
		cmd, err := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		if err == nil && strings.Contains(string(cmd), "__fetch") {
			out = append(out, e.Name())
		}
	}
	return out
}
