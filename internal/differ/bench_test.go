package differ

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// BenchmarkDiff measures a walk of the layer a busy session leaves behind:
// 20,000 files of 4 KiB in 200 directories and one file of 512 MiB, over a
// lower layer that holds the same directories. Every command of the session
// pays for one such walk.
//
//	go test -run '^$' -bench Diff -benchtime 3x ./internal/differ/
//
// "no cache" hashes everything, as the first command after a change of
// base does. "warm cache" is what every later command pays while the files
// stay as they are.
func BenchmarkDiff(b *testing.B) {
	const (
		dirs     = 200
		perDir   = 100
		fileSize = 4 << 10
		bigSize  = 512 << 20
	)
	lower, upper := b.TempDir(), b.TempDir()
	content := bytes.Repeat([]byte("sandmeter"), fileSize/9+1)[:fileSize]
	for d := range dirs {
		dir := fmt.Sprintf("dir%03d", d)
		if err := os.Mkdir(filepath.Join(lower, dir), 0o755); err != nil {
			b.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(upper, dir), 0o755); err != nil {
			b.Fatal(err)
		}
		for f := range perDir {
			if err := os.WriteFile(filepath.Join(upper, dir, fmt.Sprintf("file%03d", f)), content, 0o644); err != nil {
				b.Fatal(err)
			}
		}
	}
	// Sparse: it costs the benchmark no disk, and the walk reads and hashes
	// every byte of it all the same.
	big, err := os.Create(filepath.Join(upper, "big"))
	if err != nil {
		b.Fatal(err)
	}
	if err := big.Truncate(bigSize); err != nil {
		b.Fatal(err)
	}
	if err := big.Close(); err != nil {
		b.Fatal(err)
	}

	run := func(b *testing.B, in Input, wantHashed int64) {
		b.Helper()
		res, err := Diff(context.Background(), in, DefaultBudget())
		if err != nil {
			b.Fatal(err)
		}
		if n := len(res.Diff.Entries); n != dirs*perDir+1 {
			b.Fatalf("%d entries, want %d", n, dirs*perDir+1)
		}
		if res.Stats.FilesHashed != wantHashed {
			b.Fatalf("%d files hashed, want %d", res.Stats.FilesHashed, wantHashed)
		}
	}

	b.Run("no cache", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			run(b, Input{Upper: upper, Lowers: []string{lower}}, dirs*perDir+1)
		}
	})

	b.Run("warm cache", func(b *testing.B) {
		// A clock an hour ahead: every file reads as long settled, as it
		// is for the commands that follow the one that wrote it.
		ahead := time.Now().Add(time.Hour)
		in := Input{Upper: upper, Lowers: []string{lower}, Cache: NewHashCache(func() time.Time { return ahead })}
		run(b, in, dirs*perDir+1)
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			run(b, in, 0)
		}
	})
}
