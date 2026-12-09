package workspace

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/changeset"
)

func readArchive(t testing.TB, archive []byte) (names []string, hdrs map[string]*tar.Header, bodies map[string]string) {
	t.Helper()
	hdrs, bodies = map[string]*tar.Header{}, map[string]string{}
	tr := tar.NewReader(bytes.NewReader(archive))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		names = append(names, h.Name)
		hdrs[h.Name] = h
		bodies[h.Name] = string(b)
	}
}

func TestPackWritesRegularFilesDirectoriesAndLinksOnly(t *testing.T) {
	dir := sample(t)
	write(t, dir, "bin/setuid", "x", 0o755)
	if err := os.Chmod(filepath.Join(dir, "bin/setuid"), 0o4755); err != nil {
		t.Fatal(err)
	}
	p, archive := mustPack(t, dir, Options{})
	names, hdrs, bodies := readArchive(t, archive)

	want := []string{"README.md", "bin/", "bin/run.sh", "bin/setuid", "dangling", "empty/", "empty/.keep", "emptydir/", "link", "src/", "src/main.go", "src/util/", "src/util/util.go"}
	if strings.Join(names, " ") != strings.Join(want, " ") {
		t.Errorf("archive order:\n got %v\nwant %v", names, want)
	}
	for name, h := range hdrs {
		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeDir && h.Typeflag != tar.TypeSymlink {
			t.Errorf("%s has the type %q", name, h.Typeflag)
		}
		if h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Gname != "" {
			t.Errorf("%s carries an owner: %d:%d %q:%q", name, h.Uid, h.Gid, h.Uname, h.Gname)
		}
		if h.Mode&^0o777 != 0 {
			t.Errorf("%s has the mode %#o", name, h.Mode)
		}
		for k := range h.PAXRecords {
			if strings.Contains(k, "xattr") {
				t.Errorf("%s carries the extended attribute record %s", name, k)
			}
		}
		if h.ModTime.IsZero() {
			t.Errorf("%s lost its time", name)
		}
	}
	if hdrs["bin/setuid"].Mode != 0o755 {
		t.Errorf("setuid file packed with mode %#o, want 0755", hdrs["bin/setuid"].Mode)
	}
	if hdrs["link"].Linkname != "src/main.go" || hdrs["dangling"].Linkname != "nowhere" {
		t.Errorf("links packed as %q and %q", hdrs["link"].Linkname, hdrs["dangling"].Linkname)
	}
	if bodies["src/main.go"] != "package main\n" {
		t.Errorf("body of src/main.go: %q", bodies["src/main.go"])
	}

	// The manifest says what the archive says.
	if err := p.Manifest.Validate(); err != nil {
		t.Fatal(err)
	}
	e := entryAt(t, p.Manifest, "src/main.go")
	if e.Type != changeset.TypeFile || e.Size != 13 || e.SHA256 != hashOf("package main\n") || e.Mode != 0o644 {
		t.Errorf("manifest entry %+v", e)
	}
	if e := entryAt(t, p.Manifest, "link"); e.Type != changeset.TypeSymlink || e.Target != "src/main.go" || e.SHA256 != "" {
		t.Errorf("manifest entry %+v", e)
	}
	if got := int(p.Stats.Entries); got != len(want) {
		t.Errorf("Stats.Entries = %d, want %d", got, len(want))
	}
	if p.Cache.Len() != len(want) {
		t.Errorf("the cache holds %d entries, want %d", p.Cache.Len(), len(want))
	}
}

func TestPackIsDeterministic(t *testing.T) {
	dir := sample(t)
	p1, a1 := mustPack(t, dir, Options{})
	p2, a2 := mustPack(t, dir, Options{})
	if !bytes.Equal(a1, a2) {
		t.Error("two packs of one tree differ")
	}
	if p1.ManifestSHA256 != p2.ManifestSHA256 {
		t.Error("two packs of one tree have two manifest hashes")
	}
}

func TestPackManifestIgnoresTimes(t *testing.T) {
	dir := sample(t)
	p1, _ := mustPack(t, dir, Options{})
	touchPast(t, filepath.Join(dir, "README.md"))
	p2, _ := mustPack(t, dir, Options{})
	if p1.ManifestSHA256 != p2.ManifestSHA256 {
		t.Error("a change of time changed the manifest hash")
	}
}

func TestPackHardLinkIsAnIndependentFile(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a", "shared", 0o644)
	if err := os.Link(filepath.Join(dir, "a"), filepath.Join(dir, "b")); err != nil {
		t.Fatal(err)
	}
	_, archive := mustPack(t, dir, Options{})
	_, hdrs, bodies := readArchive(t, archive)
	for _, n := range []string{"a", "b"} {
		if hdrs[n].Typeflag != tar.TypeReg || bodies[n] != "shared" {
			t.Errorf("%s: type %q body %q", n, hdrs[n].Typeflag, bodies[n])
		}
	}
}

func TestPackSymlinkLoopAndLinkOutside(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(root, "outside")
	write(t, outside, "canary", "TOP SECRET", 0o644)
	write(t, outside, "sub/deeper", "TOP SECRET TOO", 0o644)
	dir := filepath.Join(root, "project")
	write(t, dir, "real", "x", 0o644)
	symlink(t, dir, "a", "b")
	symlink(t, dir, "b", "a")
	symlink(t, dir, "self", ".")
	symlink(t, dir, "up", "..")
	symlink(t, dir, "out", "../outside")
	symlink(t, dir, "abs", filepath.Join(outside, "canary"))

	var opened []string
	p, archive := mustPack(t, dir, Options{afterOpen: func(rel string, _ int) { opened = append(opened, rel) }})
	names, hdrs, _ := readArchive(t, archive)
	if got := strings.Join(names, " "); got != "a abs b out real self up" {
		t.Errorf("archive holds %q", got)
	}
	for _, n := range []string{"a", "abs", "b", "out", "self", "up"} {
		if hdrs[n].Typeflag != tar.TypeSymlink {
			t.Errorf("%s is not packed as a link", n)
		}
	}
	if hdrs["out"].Linkname != "../outside" {
		t.Errorf("out -> %q", hdrs["out"].Linkname)
	}
	if bytes.Contains(archive, []byte("TOP SECRET")) {
		t.Error("the archive holds the content of a file outside the project")
	}
	if strings.Join(opened, " ") != "real" {
		t.Errorf("the pack opened %v, want only real", opened)
	}
	if p.Stats.Entries != 7 {
		t.Errorf("entries = %d", p.Stats.Entries)
	}
}

func TestPackSkipsSpecialFilesAndListsThem(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "ok", "x", 0o644)
	if err := unix.Mkfifo(filepath.Join(dir, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: filepath.Join(dir, "sock")}); err != nil {
		t.Skipf("cannot bind a socket here: %v", err)
	}
	mknodWhiteout(t, filepath.Join(dir, "chardev"))

	p, archive := mustPack(t, dir, Options{})
	names, _, _ := readArchive(t, archive)
	if strings.Join(names, " ") != "ok" {
		t.Errorf("archive holds %v", names)
	}
	got := reasonsOf(p.Stats.Skipped)
	want := map[string]string{"pipe": SkipFIFO, "sock": SkipSocket, "chardev": SkipDevice}
	for path, reason := range want {
		if got[path] != reason {
			t.Errorf("%s: skip reason %q, want %q (all: %v)", path, got[path], reason, got)
		}
	}
	if p.Stats.SkippedTotal != 3 {
		t.Errorf("SkippedTotal = %d", p.Stats.SkippedTotal)
	}
}

func TestPackSkipsAnUnreadableFileAndDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads everything")
	}
	dir := t.TempDir()
	write(t, dir, "ok", "x", 0o644)
	write(t, dir, "secret", "x", 0o000)
	write(t, dir, "closed/inside", "x", 0o644)
	if err := os.Chmod(filepath.Join(dir, "closed"), 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(filepath.Join(dir, "closed"), 0o755)

	p, archive := mustPack(t, dir, Options{})
	names, _, _ := readArchive(t, archive)
	if strings.Join(names, " ") != "ok" {
		t.Errorf("archive holds %v", names)
	}
	got := reasonsOf(p.Stats.Skipped)
	if got["secret"] != SkipUnreadable || got["closed"] != SkipUnreadable {
		t.Errorf("skips: %v", got)
	}
	if _, ok := p.Manifest.Lookup("closed"); ok {
		t.Error("the manifest holds a directory that was left out")
	}
}

func TestPackSkipsNamesAndTargetsThatAreNotText(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "ok", "x", 0o644)
	if err := os.WriteFile(filepath.Join(dir, "bad\xffname"), []byte("x"), 0o644); err != nil {
		t.Skipf("this file system refuses a name that is not UTF-8: %v", err)
	}
	if err := os.Symlink("t\xfftarget", filepath.Join(dir, "badlink")); err != nil {
		t.Fatal(err)
	}
	p, _ := mustPack(t, dir, Options{})
	got := reasonsOf(p.Stats.Skipped)
	if got[`"bad\xffname"`] != SkipName || got["badlink"] != SkipTarget {
		t.Errorf("skips: %v", got)
	}
	if p.Stats.Entries != 1 {
		t.Errorf("entries = %d", p.Stats.Entries)
	}
}

// deepDir creates levels nested directories below dir, each named by name
// (repeated to width bytes), with one file in the deepest, using descriptors
// so that no path longer than the kernel allows is ever resolved.
func deepDir(t testing.TB, dir string, levels, width int) {
	t.Helper()
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < levels; i++ {
		name := strings.Repeat(string(rune('a'+i%26)), width)
		if err := unix.Mkdirat(fd, name, 0o755); err != nil {
			t.Fatalf("level %d: %v", i, err)
		}
		next, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			t.Fatal(err)
		}
		unix.Close(fd)
		fd = next
	}
	f, err := unix.Openat(fd, "leaf", unix.O_WRONLY|unix.O_CREAT, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	unix.Close(f)
	unix.Close(fd)
}

func TestPackStopsAtTheCapsAndNamesThem(t *testing.T) {
	t.Run("path of 4096 bytes", func(t *testing.T) {
		dir := t.TempDir()
		// 16 levels of 255 bytes and a slash each make 4,096 bytes before the
		// leaf: the leaf's path is the first over the cap.
		deepDir(t, dir, 16, 255)
		_, err := Pack(context.Background(), dir, Options{}, io.Discard)
		var le *LimitError
		if !errors.As(err, &le) || !errors.Is(err, ErrLimit) {
			t.Fatalf("want a limit error, got %v", err)
		}
		if le.What != "bytes in a path" || le.Max != 4096 || le.Reached <= 4096 {
			t.Errorf("%+v", le)
		}
		if !strings.Contains(err.Error(), "--exclude") {
			t.Errorf("the message does not say what to do: %v", err)
		}
	})
	t.Run("257 levels", func(t *testing.T) {
		dir := t.TempDir()
		deepDir(t, dir, 256, 1)
		_, err := Pack(context.Background(), dir, Options{}, io.Discard)
		var le *LimitError
		if !errors.As(err, &le) {
			t.Fatalf("want a limit error, got %v", err)
		}
		if le.What != "levels of directories" || le.Max != 256 || le.Reached != 257 {
			t.Errorf("%+v", le)
		}
	})
	t.Run("256 levels pass", func(t *testing.T) {
		dir := t.TempDir()
		deepDir(t, dir, 255, 1)
		if _, err := Pack(context.Background(), dir, Options{}, io.Discard); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("entries", func(t *testing.T) {
		dir := t.TempDir()
		for i := 0; i < 11; i++ {
			write(t, dir, "f"+strings.Repeat("x", i), "", 0o644)
		}
		_, err := Pack(context.Background(), dir, Options{MaxEntries: 10}, io.Discard)
		var le *LimitError
		if !errors.As(err, &le) || le.What != "entries" || le.Max != 10 || le.Reached != 11 {
			t.Fatalf("got %v", err)
		}
		if !strings.Contains(err.Error(), "--exclude") || !strings.Contains(err.Error(), "11") {
			t.Errorf("the message must name the count and --exclude: %v", err)
		}
	})
	t.Run("bytes count the apparent size of a sparse file", func(t *testing.T) {
		dir := t.TempDir()
		f, err := os.Create(filepath.Join(dir, "sparse"))
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(1 << 40); err != nil {
			t.Skipf("no sparse files here: %v", err)
		}
		f.Close()
		_, err = Pack(context.Background(), dir, Options{}, io.Discard)
		var le *LimitError
		if !errors.As(err, &le) || !strings.HasPrefix(le.What, "bytes") || le.Reached != 1<<40 {
			t.Fatalf("got %v", err)
		}
	})
}

func TestPackStopsAt200001Entries(t *testing.T) {
	if testing.Short() {
		t.Skip("creates 200,001 files")
	}
	dir := t.TempDir()
	// 200 directories of 1,000 files make 200,200 entries with the
	// directories themselves: the walk crosses the cap of 200,000.
	for d := 0; d < 200; d++ {
		sub := filepath.Join(dir, fmt.Sprintf("d%03d", d))
		if err := os.Mkdir(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 1000; i++ {
			f, err := os.Create(filepath.Join(sub, fmt.Sprintf("f%04d", i)))
			if err != nil {
				t.Fatal(err)
			}
			f.Close()
		}
	}
	_, err := Pack(context.Background(), dir, Options{}, io.Discard)
	var le *LimitError
	if !errors.As(err, &le) || le.What != "entries" || le.Max != 200000 || le.Reached != 200001 {
		t.Fatalf("got %v", err)
	}
	if !strings.Contains(err.Error(), "--exclude") {
		t.Errorf("the message does not name --exclude: %v", err)
	}
}

func TestPackFileChangedWhileRead(t *testing.T) {
	grow := func(dir string) func(string, int) {
		return func(rel string, attempt int) {
			f, err := os.OpenFile(filepath.Join(dir, rel), os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				panic(err)
			}
			f.WriteString("more")
			f.Close()
		}
	}
	t.Run("once is retried", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, "growing", "start", 0o644)
		g := grow(dir)
		p, archive := mustPack(t, dir, Options{afterOpen: func(rel string, attempt int) {
			if attempt == 0 {
				g(rel, attempt)
			}
		}})
		_, _, bodies := readArchive(t, archive)
		if bodies["growing"] != "startmore" {
			t.Errorf("body %q", bodies["growing"])
		}
		if e := entryAt(t, p.Manifest, "growing"); e.SHA256 != hashOf("startmore") || e.Size != 9 {
			t.Errorf("entry %+v", e)
		}
	})
	t.Run("twice fails with the name", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, "growing", "start", 0o644)
		opens := 0
		g := grow(dir)
		_, err := Pack(context.Background(), dir, Options{afterOpen: func(rel string, attempt int) {
			opens++
			g(rel, attempt)
		}}, io.Discard)
		if !errors.Is(err, ErrChanged) || !strings.Contains(err.Error(), "growing") {
			t.Fatalf("got %v", err)
		}
		// Read once, read again once, and then the pack gives up.
		if opens != 2 {
			t.Errorf("the file was opened %d times, want 2", opens)
		}
	})
	t.Run("a streamed file fails at once with the name", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, "big", strings.Repeat("x", 100), 0o644)
		_, err := Pack(context.Background(), dir, Options{stageLimit: 16, afterOpen: grow(dir)}, io.Discard)
		if !errors.Is(err, ErrChanged) || !strings.Contains(err.Error(), "big") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a streamed file that holds still is packed", func(t *testing.T) {
		dir := t.TempDir()
		content := strings.Repeat("0123456789", 100000)
		write(t, dir, "big", content, 0o644)
		p, archive := mustPack(t, dir, Options{stageLimit: 16})
		_, _, bodies := readArchive(t, archive)
		if bodies["big"] != content || entryAt(t, p.Manifest, "big").SHA256 != hashOf(content) {
			t.Error("the streamed file does not round-trip")
		}
	})
}

func TestPackFileThatVanishedOrWasReplaced(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a-first", "x", 0o644)
	write(t, dir, "b-swapped", "x", 0o644)
	write(t, dir, "c-gone", "x", 0o644)
	ran := false
	p, archive := mustPack(t, dir, Options{afterOpen: func(rel string, attempt int) {
		// Runs once the first file is open, after the walk: swap the next
		// file for a directory and remove the last.
		if rel != "a-first" {
			return
		}
		ran = true
		os.Remove(filepath.Join(dir, "b-swapped"))
		if err := os.Mkdir(filepath.Join(dir, "b-swapped"), 0o755); err != nil {
			t.Error(err)
		}
		os.Remove(filepath.Join(dir, "c-gone"))
	}})
	if !ran {
		t.Fatal("the hook never ran")
	}
	names, _, _ := readArchive(t, archive)
	if strings.Join(names, " ") != "a-first" {
		t.Errorf("archive holds %v", names)
	}
	got := reasonsOf(p.Stats.Skipped)
	if got["b-swapped"] != SkipVanished || got["c-gone"] != SkipVanished {
		t.Errorf("skips: %v", got)
	}
	if _, ok := p.Manifest.Lookup("b-swapped"); ok {
		t.Error("the manifest holds a file that was not packed")
	}
}

func TestPackExcludes(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "keep.go", "x", 0o644)
	write(t, dir, "node_modules/pkg/index.js", "x", 0o644)
	write(t, dir, "sub/node_modules/pkg/index.js", "x", 0o644)
	write(t, dir, "sub/node_modules_file", "x", 0o644) // not the pattern
	write(t, dir, "node_modules_x", "x", 0o644)
	write(t, dir, "debug.log", "x", 0o644)
	write(t, dir, "sub/deep/trace.log", "x", 0o644)
	write(t, dir, "build/out/a.o", "x", 0o644)
	write(t, dir, "build/src.c", "x", 0o644)
	write(t, dir, "other/build/out/b.o", "x", 0o644) // build/out is anchored
	write(t, dir, ".git/config", "x", 0o644)
	write(t, dir, "docs/name", "x", 0o644)
	mkdir(t, dir, "name/inner", 0o755)

	names := func(opt Options) string {
		_, archive := mustPack(t, dir, opt)
		got, _, _ := readArchive(t, archive)
		return strings.Join(got, " ")
	}
	// Nothing is excluded by default, .git included.
	all := names(Options{})
	if !strings.Contains(all, ".git/config") || !strings.Contains(all, "node_modules/pkg/index.js") {
		t.Errorf("a default pack left something out: %s", all)
	}
	p, archive := mustPack(t, dir, Options{Exclude: []string{"node_modules/", "*.log", "build/out"}})
	got, _, _ := readArchive(t, archive)
	joined := strings.Join(got, " ")
	have := map[string]bool{}
	for _, n := range got {
		have[n] = true
	}
	for _, bad := range []string{"node_modules/", "sub/node_modules/", "debug.log", "sub/deep/trace.log", "build/out/", "build/out/a.o"} {
		if have[bad] {
			t.Errorf("%s was not excluded:\n%s", bad, joined)
		}
	}
	for _, good := range []string{"keep.go", "sub/node_modules_file", "node_modules_x", "build/src.c", "other/build/out/b.o", ".git/config"} {
		if !have[good] {
			t.Errorf("%s was excluded:\n%s", good, joined)
		}
	}
	// node_modules, two of them, debug.log, trace.log, build/out.
	if p.Stats.Excluded != 5 {
		t.Errorf("Excluded = %d, want 5", p.Stats.Excluded)
	}

	// A pattern that matches a file and not a directory.
	got2 := names(Options{Exclude: []string{"name/"}})
	if !strings.Contains(got2, "docs/name") || strings.Contains(got2, "name/inner") {
		t.Errorf("name/ must drop the directory and keep the file:\n%s", got2)
	}
	got3 := names(Options{Exclude: []string{"name"}})
	if strings.Contains(got3, "docs/name") || strings.Contains(got3, "name/inner") {
		t.Errorf("name must drop both:\n%s", got3)
	}
}

// A leading slash anchors a pattern to the project directory, as a slash
// anywhere else does.
func TestPackExcludeLeadingSlashIsAnchored(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "build/a.o", "x", 0o644)
	write(t, dir, "src/build/b.o", "x", 0o644)
	write(t, dir, "src/main.go", "x", 0o644)
	write(t, dir, "top.log", "x", 0o644)
	write(t, dir, "sub/top.log", "x", 0o644)
	_, archive := mustPack(t, dir, Options{Exclude: []string{"/build", "/top.log"}})
	got, _, _ := readArchive(t, archive)
	have := map[string]bool{}
	for _, n := range got {
		have[n] = true
	}
	for _, bad := range []string{"build/", "build/a.o", "top.log"} {
		if have[bad] {
			t.Errorf("%s was not excluded: %v", bad, got)
		}
	}
	for _, good := range []string{"src/build/", "src/build/b.o", "src/main.go", "sub/top.log"} {
		if !have[good] {
			t.Errorf("%s was excluded by a pattern anchored at the top: %v", good, got)
		}
	}
}

func TestPackRefusesAMalformedPattern(t *testing.T) {
	for _, bad := range []string{"[", "", "/", "a[", ".."} {
		_, err := Pack(context.Background(), t.TempDir(), Options{Exclude: []string{bad}}, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "exclude pattern") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestSecretTable(t *testing.T) {
	warns := []string{
		".env", "sub/.env", ".env.local", ".env.production", "server.pem", "a/b/tls.key",
		"id_rsa", "id_rsa.pub", "keys/id_ed25519", "id_ed25519_sk", ".npmrc", "home/.netrc",
		".pypirc", ".aws/credentials", "x/.aws/credentials",
	}
	quiet := []string{
		"env", "environment", ".environment", "dotenv", ".envrc", "pem", "keyfile", "monkey", "key.txt", "notes.pem.txt",
		"id_dsa", "my_id_rsa", "npmrc", ".npmrc.bak", "netrc", "pypirc", "credentials", "aws/credentials", ".aws/config",
		".aws/credentials/x", "credentials.json",
	}
	for _, p := range warns {
		if secretWhy(p) == "" {
			t.Errorf("%s should warn", p)
		}
	}
	for _, p := range quiet {
		if why := secretWhy(p); why != "" {
			t.Errorf("%s should not warn (%s)", p, why)
		}
	}
}

func TestPackWarnsAboutSecretsAndPacksThem(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, ".env", "TOKEN=abc", 0o600)
	write(t, dir, "ok.txt", "x", 0o644)
	write(t, dir, ".aws/credentials", "x", 0o600)
	p, archive := mustPack(t, dir, Options{})
	names, _, _ := readArchive(t, archive)
	if !strings.Contains(strings.Join(names, " "), ".env") {
		t.Error("a file that looks like a secret was not packed")
	}
	if p.Stats.WarningsTotal != 2 || len(p.Stats.Warnings) != 2 {
		t.Fatalf("warnings: %+v", p.Stats.Warnings)
	}
	if p.Stats.Warnings[0].Path != ".aws/credentials" && p.Stats.Warnings[1].Path != ".aws/credentials" {
		t.Errorf("warnings: %+v", p.Stats.Warnings)
	}
}

func TestPackDoesNotFollowTheProjectDirectoryLinkInside(t *testing.T) {
	// The directory itself may be reached through a link: the user's own
	// path. What is below it is never followed.
	real := t.TempDir()
	write(t, real, "f", "x", 0o644)
	linkdir := filepath.Join(t.TempDir(), "proj")
	if err := os.Symlink(real, linkdir); err != nil {
		t.Fatal(err)
	}
	p, _ := mustPack(t, linkdir, Options{})
	if p.Stats.Entries != 1 {
		t.Errorf("entries = %d", p.Stats.Entries)
	}
}

func TestPackStopsWithTheContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Pack(ctx, sample(t), Options{}, io.Discard)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
}
