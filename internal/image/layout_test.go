package image

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// The layout is written down in the package comment so that a test of
// another package can lay out a store without a registry. This is that
// recipe, followed to the letter: if it stops working, the comment is
// wrong or the store changed its layout.
func TestAStoreLaidOutByHandLoads(t *testing.T) {
	root := filepath.Join(t.TempDir(), "store")
	layer := hexOf([]byte("layer"))
	manifest := hexOf([]byte("manifest"))
	for _, d := range []string{root, root + "/images", root + "/layers/0/sha256/" + layer} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		"format":                                 "images 1\n",
		"layers/0/sha256/" + layer + ".complete": `{"format":1,"id_base":0,"id_range":65536,"overlay_whiteouts":true,"entries":1,"bytes":1}`,
		"images/" + manifest + ".json":           `{"digest":"sha256:` + manifest + `","diff_ids":["sha256:` + layer + `"],"platform":"linux/` + runtime.GOARCH + `","config":{"env":["A=1"]}}`,
		"refs.json":                              `{"registry.example/t/img:1":"sha256:` + manifest + `","docker.io/library/alpine:latest":"sha256:` + manifest + `"}`,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// References are keyed in their canonical form: every spelling of one
	// image finds it.
	s := &Store{Root: root}
	for _, spelling := range []string{"REGISTRY.example/t/img:1", "alpine", "docker.io/library/alpine", "index.docker.io/library/alpine:latest"} {
		if _, err := s.Load(spelling); err != nil {
			t.Errorf("Load(%q): %v", spelling, err)
		}
	}
	img, err := s.Load("registry.example/t/img:1")
	if err != nil {
		t.Fatal(err)
	}
	if len(img.Layers) != 1 || img.Config.Env[0] != "A=1" || img.Ref != "registry.example/t/img:1" {
		t.Fatalf("image = %+v", img)
	}
}
