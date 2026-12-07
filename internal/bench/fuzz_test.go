package bench

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzRenderFiles feeds arbitrary bytes to the report renderer as a record
// file. The file is whatever the report command is pointed at, so it either
// renders a page or says why not, and never panics.
func FuzzRenderFiles(f *testing.F) {
	seed, err := os.ReadFile(filepath.Join("testdata", "record.golden.json"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte(`{"schema":"sandmeter.bench/v1"}`))
	f.Add([]byte(`{"schema":"sandmeter.bench/v1","backends":[{"backend":"native"}]}`))
	f.Add([]byte(`[]`))
	f.Add([]byte(``))
	f.Fuzz(func(t *testing.T, data []byte) {
		path := filepath.Join(t.TempDir(), "record.json")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if page, err := RenderFiles(path); err == nil && page == "" {
			t.Fatalf("no page and no error for %q", data)
		}
		if line, err := SummaryLine(path); err == nil && line == "" {
			t.Fatalf("no summary and no error for %q", data)
		}
	})
}
