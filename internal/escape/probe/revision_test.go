package probe

import (
	"crypto/sha256"
	"encoding/hex"
	"go/scanner"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/escape"
)

// recordedSources holds, for each revision of the probe, the digest of its
// code at that revision. The string the probe prints, and the harness
// checks, names the revision and the scripts but cannot see the code of the
// verbs: a verb that changed what it does without a new revision would be
// taken for the old one, and the harness would accept a stale probe. This
// table ties the two. Changing the code of the probe changes the digest
// below; the test then asks for escape.ProbeRevision to be raised and for a
// new row, and it refuses a row that reuses a revision or a digest.
//
// Comments and formatting do not change the digest: it is taken over the
// tokens of the code, which a new release of the compiler does not change.
var recordedSources = []struct {
	revision int
	digest   string
}{
	// Before the digest was recorded.
	{1, "-"},
	{2, "242b0618e2e8"},
	{3, "2ec2c955fe73"},
	{4, "d2586b5bf65f"},
	{5, "f7b5e3ed1bc0"},
}

// sourcesDigest hashes the code of the probe: the package and the one file
// of the command, comments and layout left out.
func sourcesDigest(t *testing.T) string {
	t.Helper()
	var files []string
	for _, pattern := range []string{"*.go", filepath.Join("..", "..", "..", "cmd", "sandmeter-probe", "*.go")} {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range matches {
			if !strings.HasSuffix(m, "_test.go") {
				files = append(files, m)
			}
		}
	}
	sort.Strings(files)
	if len(files) < 5 {
		t.Fatalf("found %d source files of the probe: %v", len(files), files)
	}
	h := sha256.New()
	for _, name := range files {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		h.Write([]byte(filepath.Base(name) + "\n"))
		var sc scanner.Scanner
		fset := token.NewFileSet()
		sc.Init(fset.AddFile(name, fset.Base(), len(src)), src, nil, 0)
		for {
			_, tok, lit := sc.Scan()
			if tok == token.EOF {
				break
			}
			h.Write([]byte(tok.String() + " " + lit + "\n"))
		}
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
}

func TestProbeRevisionFollowsItsCode(t *testing.T) {
	last := recordedSources[len(recordedSources)-1]
	seen := map[string]bool{}
	for i, row := range recordedSources {
		if i > 0 && row.revision <= recordedSources[i-1].revision {
			t.Errorf("revision %d follows revision %d: the table only grows", row.revision, recordedSources[i-1].revision)
		}
		if seen[row.digest] {
			t.Errorf("revision %d has the digest %s of another revision", row.revision, row.digest)
		}
		seen[row.digest] = true
	}
	if last.revision != escape.ProbeRevision {
		t.Errorf("escape.ProbeRevision is %d, the last row of the table is revision %d: keep them equal", escape.ProbeRevision, last.revision)
	}
	if got := sourcesDigest(t); got != last.digest {
		t.Errorf("the code of the probe has the digest %s, revision %d was recorded with %s.\n"+
			"A change of what a verb does, prints or exits with needs a new revision: raise ProbeRevision in internal/escape/build.go "+
			"and add the row {%d, %q} to this table", got, last.revision, last.digest, last.revision+1, got)
	}
}
