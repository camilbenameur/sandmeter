package image

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const registryModule = "github.com/google/go-containerregistry"

// The registry client and the decompressors are linked into the fetcher and
// nowhere else: a process that owns the store never speaks to a registry
// and never decompresses what one sent. The check is on the source, so that
// a later edit that imports the client elsewhere fails here, not in review.
func TestOnlyTheFetcherImportsTheRegistryClient(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	seen := false
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range parsed.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			bad := strings.HasPrefix(path, registryModule) ||
				path == "compress/gzip" || path == "compress/bzip2" || path == "compress/flate" || path == "compress/zlib" ||
				strings.Contains(path, "klauspost/compress") || strings.Contains(path, "zstd")
			switch {
			case bad && f == "fetch.go":
				seen = true
			case bad:
				t.Errorf("%s imports %s: only fetch.go may link the registry client or a decompressor", f, path)
			}
		}
	}
	if !seen {
		t.Error("fetch.go no longer imports the registry client: the fetcher is not where this test expects it")
	}
	if _, err := os.Stat("fetch.go"); err != nil {
		t.Error(err)
	}
}
