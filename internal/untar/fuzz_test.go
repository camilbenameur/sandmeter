package untar

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// fuzzSeeds are archives that each exercise one of the ways an archive can
// try to reach outside its destination or cost more than it should.
func fuzzSeeds(t testing.TB) [][]byte {
	all := func(r *bytes.Reader) []byte {
		b, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	setuid := fileE("bin/su", "x", 0o6755)
	setuid.hdr.Uid, setuid.hdr.Gid = 1_000_000, 3
	xattr := fileE("cap", "x", 0o755)
	xattr.hdr.PAXRecords = map[string]string{"SCHILY.xattr.security.capability": "\x01"}
	return [][]byte{
		all(buildTar(t, dirE("etc/", 0o755), fileE("etc/hello", "hi", 0o640), linkE("etc/rel", "hello"), hardE("etc/hard", "etc/hello"))),
		all(buildTar(t, fileE("../outside/pwn", "x", 0o644), fileE("/../outside/pwn3", "x", 0o644), hardE("h", "../outside/target"))),
		all(buildTar(t, linkE("link", "../outside"), fileE("link/evil", "pwn", 0o644))),
		all(buildTar(t, linkE("link", "/../outside"), dirE("link/sub", 0o755))),
		all(buildTar(t, linkE("a", "b"), linkE("b", "/a"), fileE("a/f", "x", 0o644))),
		all(buildTar(t, linkE("lib", "/usr/lib"), fileE("lib/libc.so", "elf", 0o755))),
		all(buildTar(t, linkE("f", "../outside/victim"), fileE("f", "new", 0o644))),
		all(buildTar(t, fileE("d/gone", "x", 0o644), fileE("d/.wh.gone", "", 0o644), fileE("opq/.wh..wh..opq", "", 0o644), fileE("x/.wh..wh.plnk", "", 0o644))),
		all(buildTar(t, fileE(".wh.d", "", 0o644), dirE("d/", 0o500), fileE("d/new", "n", 0o644), fileE("d", "file", 0o644), dirE("d/", 0o1777))),
		all(buildTar(t, dirE("ro/", 0o555), fileE("ro/inside", "x", 0o644), dirE("ro/sub/", 0o000))),
		all(buildTar(t, ent{hdr: tar.Header{Typeflag: tar.TypeChar, Name: "dev/null", Devmajor: 1, Devminor: 3}}, ent{hdr: tar.Header{Typeflag: tar.TypeFifo, Name: "fifo"}})),
		all(buildTar(t, setuid, xattr, fileE(".", "x", 0o644), linkE("./", "/etc"), fileE("a/.wh..", "", 0o644))),
		all(buildTar(t, fileE(deepName(40)+"/f", "", 0o644), fileE(strings.Repeat("n", 255), "", 0o644))),
		gnuSparse("holes", 4096, 1024, "hello"),
		gnuSparse("holes", 1<<40, 0, "x"),
	}
}

// FuzzExtract holds the extractor to what it promises for any bytes at all:
// nothing is written outside the destination, the caps hold, and in the
// mode of a project nothing of the kinds it refuses is left in the tree.
//
// The oracle for "outside" is a sibling directory of the destination that
// must stay empty, and a file next to it that must keep its content: paths
// with "..", absolute paths and links all aim at them in the seeds.
func FuzzExtract(f *testing.F) {
	for _, seed := range fuzzSeeds(f) {
		f.Add(seed)
	}
	const maxBytes, maxEntries = 1 << 20, 500
	layer := Options{IDShift: 100000, Whiteouts: WhiteoutRecord, MaxBytes: maxBytes, MaxEntries: maxEntries}
	project := projectOptions()
	project.MaxBytes, project.MaxEntries = maxBytes, maxEntries
	change := project
	change.Replace = true

	f.Fuzz(func(t *testing.T, data []byte) {
		// In a fixed order: the fuzzer compares the coverage of two runs of
		// one input.
		for _, mode := range []struct {
			name string
			opt  Options
		}{{"layer", layer}, {"project", project}, {"change", change}} {
			name, opt := mode.name, mode.opt
			dst, sibling := sandboxDirs(t)
			victim := filepath.Join(filepath.Dir(dst), "victim")
			if err := os.WriteFile(victim, []byte("safe"), 0o600); err != nil {
				t.Fatal(err)
			}
			if opt.Replace {
				// A change set lands on a tree that is already there.
				if _, err := Extract(context.Background(), buildTar(t, fileE("a/b", "1", 0o644), linkE("l", "a"), fileE("f", "2", 0o644)), dst, project); err != nil {
					t.Fatal(err)
				}
			}
			seen := 0
			opt.OnEntry = func(e Entry) error {
				seen++
				if e.UID < opt.IDShift || uint64(e.UID) >= uint64(opt.IDShift)+DefaultIDRange || e.GID < opt.IDShift || uint64(e.GID) >= uint64(opt.IDShift)+DefaultIDRange {
					if e.Type != TypeHardlink && e.Type != TypeWhiteout && e.Type != TypeOpaque {
						t.Errorf("%s: %q is given the owner %d:%d, outside the range of the sandbox", name, e.Path, e.UID, e.GID)
					}
				}
				if e.Path == "" || e.Path == ".." || strings.HasPrefix(e.Path, "../") || strings.HasPrefix(e.Path, "/") {
					t.Errorf("%s: reported the path %q", name, e.Path)
				}
				return nil
			}
			// The error is not judged: most inputs are not archives. What
			// was done before it is.
			// A few kilobytes of anything are dealt with at once: an input
			// that keeps the extractor busy is a finding.
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			t0 := time.Now()
			stats, xerr := Extract(ctx, bytes.NewReader(data), dst, opt)
			if d := time.Since(t0); d > 200*time.Millisecond {
				os.Stderr.WriteString(name + " slow: " + d.String() + " len=" + strconv.Itoa(len(data)) + " entries=" + strconv.Itoa(stats.Entries) + " err=" + fmt.Sprint(xerr) + "\n")
			}
			if ctx.Err() != nil {
				t.Errorf("%s: the extraction of %d bytes was still running after a minute", name, len(data))
			}
			cancel()

			assertEmpty(t, sibling)
			if got, rerr := os.ReadFile(victim); rerr != nil || string(got) != "safe" {
				t.Fatalf("%s: the file next to the destination is %q (%v)", name, got, rerr)
			}
			if stats.Bytes > maxBytes+int64(64<<10) {
				t.Errorf("%s: %d bytes written, the cap is %d", name, stats.Bytes, maxBytes)
			}
			if stats.Entries > maxEntries+1 {
				t.Errorf("%s: %d entries counted, the cap is %d", name, stats.Entries, maxEntries)
			}
			// An entry is reported once, and once more when a directory is
			// made opaque for it.
			if seen > 2*stats.Entries {
				t.Errorf("%s: %d reports for %d entries", name, seen, stats.Entries)
			}
			for reason, sk := range stats.Skipped {
				if len(sk.Names) > MaxNames || sk.Count < len(sk.Names) {
					t.Errorf("%s: skip list %q holds %d names for a count of %d", name, reason, len(sk.Names), sk.Count)
				}
			}

			// What is in the tree. The walk also makes every directory
			// removable again, whatever mode the archive gave it.
			inodes := 0
			werr := filepath.WalkDir(dst, func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if d.IsDir() {
					if err := os.Chmod(p, 0o700); err != nil {
						return err
					}
				}
				inodes++
				fi, err := os.Lstat(p)
				if err != nil {
					return err
				}
				if fi.Mode()&(os.ModeDevice|os.ModeNamedPipe|os.ModeSocket) != 0 {
					t.Errorf("%s: %s is a special file (%v)", name, p, fi.Mode())
				}
				if opt.Squash {
					if fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 && !d.IsDir() {
						t.Errorf("%s: %s kept a bit above 0777 (%v)", name, p, fi.Mode())
					}
					if fi.Mode().IsRegular() && fi.Sys().(*syscall.Stat_t).Nlink > 1 {
						t.Errorf("%s: %s has %d names: a hard link got through", name, p, fi.Sys().(*syscall.Stat_t).Nlink)
					}
				}
				return nil
			})
			if werr != nil {
				t.Fatalf("%s: walking the result: %v", name, werr)
			}
			// The destination and, for a change set, the five inodes of the
			// tree it lands on.
			if inodes > stats.Entries+1+5 {
				t.Errorf("%s: %d inodes in the destination for %d entries", name, inodes, stats.Entries)
			}
		}
	})
}
