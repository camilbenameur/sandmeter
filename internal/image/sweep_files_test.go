package image

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A write that is cut short between creating its temporary file and renaming
// it leaves the file behind, next to refs.json, among the images and beside
// the layer markers. The sweep removes what is old, and nothing that a live
// write may be about to rename.
func TestSweepRemovesTheTemporaryFilesOfWritesThatWereCutShort(t *testing.T) {
	ref := pushTestImage(t)
	s, _ := newTestStore(t)
	if _, err := s.Pull(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	layers := filepath.Join(s.baseDir(s.root), "sha256")
	old := time.Now().Add(-2 * time.Hour)
	longAgo := time.Now().Add(-8 * 24 * time.Hour)
	yesterday := time.Now().Add(-24 * time.Hour)

	type f struct {
		path string
		when time.Time
		gone bool
	}
	files := []f{
		{filepath.Join(s.root, ".refs.json.tmp-1111"), old, true},
		{filepath.Join(s.root, "images", ".abc.json.tmp-2222"), old, true},
		{filepath.Join(layers, ".abc.complete.tmp-3333"), old, true},
		// A write in progress.
		{filepath.Join(s.root, ".refs.json.tmp-4444"), time.Now(), false},
		{filepath.Join(layers, ".def.complete.tmp-5555"), time.Now(), false},
		// What is not a temporary file of the store is not touched.
		{filepath.Join(s.root, ".keep"), old, false},
		{filepath.Join(s.root, "tmp-no-dot"), old, false},
		// The copies of a refs.json that could not be read stay for a week.
		{filepath.Join(s.root, "refs.json.corrupt-100"), longAgo, true},
		{filepath.Join(s.root, "refs.json.corrupt-200"), yesterday, false},
	}
	for _, x := range files {
		if err := os.WriteFile(x.path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(x.path, x.when, x.when); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := s.Pull(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	for _, x := range files {
		_, err := os.Lstat(x.path)
		switch {
		case x.gone && !errors.Is(err, fs.ErrNotExist):
			t.Errorf("%s is still there: %v", x.path, err)
		case !x.gone && err != nil:
			t.Errorf("%s was removed: %v", x.path, err)
		}
	}
}
