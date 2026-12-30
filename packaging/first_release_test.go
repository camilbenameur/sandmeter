package packaging

import (
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestFirstReleaseIsNoEarlierBuild: until the first release has its section
// in the changelog, no page and no comment tells in the past what that
// release did. It is cut from this tree: what only earlier builds from source
// did would then be said of the release itself.
func TestFirstReleaseIsNoEarlierBuild(t *testing.T) {
	const first = "0.1.0-alpha.1"
	if strings.Contains(read(t, "CHANGELOG.md"), "\n## ["+first+"]") {
		t.Skip("released: what it did can be told")
	}
	past := regexp.MustCompile(regexp.QuoteMeta(first) + `,? (among them|did|had|kept|left|made|ran|recorded|signed|was|wrote)\b`)
	// Comments and wrapped lines: a sentence is read as one line.
	markers := strings.NewReplacer("//", " ", "#", " ")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !slices.Contains([]string{".go", ".md", ".sh", ".toml", ".yaml", ".yml"}, filepath.Ext(path)) {
			return nil
		}
		name, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		flat := strings.Join(strings.Fields(markers.Replace(read(t, name))), " ")
		for _, m := range past.FindAllStringIndex(flat, -1) {
			t.Errorf("%s: %q: the first release is not an earlier build", name, flat[max(0, m[0]-40):min(len(flat), m[1]+40)])
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
