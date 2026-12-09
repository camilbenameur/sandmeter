package changeset

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/receipt"
)

// ---- what is printed ----

// noRawControls fails the test when s holds a byte that could redraw a
// terminal: a control character, or a byte that is not UTF-8.
func noRawControls(t *testing.T, what, s string) {
	t.Helper()
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0xfffd {
			t.Errorf("%s holds the raw character %U: %q", what, r, s)
			return
		}
	}
}

func TestSafeText(t *testing.T) {
	for in, want := range map[string]string{
		"plain text: ok":     "plain text: ok",
		"mkdirat \x1b[2Kx":   `mkdirat \x1b[2Kx`,
		"c1\u0085x":          `c1\u0085x`,
		"\u202egpj.exe":      `\u202egpj.exe`,
		"bad\xffbyte":        `bad\xffbyte`,
		"line\nbreak":        `line\x0abreak`,
		"é and €":            "é and €",
		"del\x7f":            `del\x7f`,
		"tag\U000e0041":      `tag\U000e0041`,
		"quote \"kept\" \\ ": `quote "kept" \ `,
	} {
		if got := safeText(in); got != want {
			t.Errorf("safeText(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestDetailIsSafeToPrint: with a project the user cannot write into, the
// mkdir and the symlink of a sandbox-chosen name fail with the error of the
// operating system, which holds the name. The outcome that carries it is safe
// to print: no raw escape sequence reaches a terminal.
func TestDetailIsSafeToPrint(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a directory cannot be made unwritable for root")
	}
	w := newWorld(t)
	evil := "\x1b[2Kevil"
	v := w.verified(t, spec{entries: []ExportEntry{
		{Path: evil, Op: OpAdd, Type: TypeDir, Mode: 0o755},
		link("\x1b[2Jl", "\x1b[2Ktarget"),
	}})
	if err := os.Chmod(w.project, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(w.project, 0o755) })
	_, res := w.apply(t, v, PlanOptions{})
	if len(res.Failed) != 2 {
		t.Fatalf("failed: %+v", res.Failed)
	}
	for _, o := range res.Failed {
		noRawControls(t, "Detail of "+o.Name, o.Detail)
		noRawControls(t, "Name", o.Name)
		if !strings.Contains(o.Detail, `\x1b[2`) {
			t.Errorf("the detail does not say what failed: %q", o.Detail)
		}
	}
}

// TestParentErrorsAreSafeToPrint: the error of a directory that cannot be
// entered names the directory, and is safe to print whether it is read as an
// error or as the detail of an outcome.
func TestParentErrorsAreSafeToPrint(t *testing.T) {
	w := newWorld(t)
	w.symlink("elsewhere", "\x1b[2Kd")
	w.write("\x1b[2Kf", "x")
	root, err := os.OpenRoot(w.project)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, p := range []string{"\x1b[2Kd/x", "\x1b[2Kf/x", "\x1b[2Kmissing/x"} {
		_, _, _, err := enterParent(root, p)
		if err == nil {
			t.Fatalf("%q entered", p)
		}
		noRawControls(t, "error for "+QuoteName(p), err.Error())
	}
}

// ---- writes that fail ----

type failingWriter struct{ err error }

func (f failingWriter) Write([]byte) (int, error) { return 0, f.err }

// TestAFullDiskIsTheFilesFailure: a write that fails because the disk is
// full is that file's failure, with the error of the system, not a change set
// that "changed after it was verified"; the files after it are still
// written, and nothing of the failed one stays.
func TestAFullDiskIsTheFilesFailure(t *testing.T) {
	w := newWorld(t)
	big := strings.Repeat("x", 10_000)
	v := w.verified(t, spec{
		entries: []ExportEntry{fileEntry("a", big, OpAdd), fileEntry("b", "small", OpAdd)},
		bodies:  map[string][]byte{"a": []byte(big), "b": []byte("small")},
	})
	plan, err := v.Plan(w.project, PlanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	res, err := Apply(t.Context(), plan, ApplyOptions{
		geteuid: func() int { return 1000 },
		umask:   func() fs.FileMode { return 0o022 },
		dest: func(f io.Writer) io.Writer {
			calls++
			if calls == 1 {
				return failingWriter{syscall.ENOSPC}
			}
			return f
		},
	})
	if err != nil {
		t.Fatalf("a failed write stopped the apply: %v", err)
	}
	if errors.Is(err, ErrSpoolChanged) {
		t.Error("a full disk was reported as a changed change set")
	}
	if len(res.Failed) != 1 || res.Failed[0].Path != "a" || res.Failed[0].Reason != ReasonFailed || !strings.Contains(res.Failed[0].Detail, "no space left") {
		t.Errorf("failed: %+v", res.Failed)
	}
	if len(res.Applied) != 1 || res.Applied[0].Path != "b" || w.read("b") != "small" {
		t.Errorf("applied: %+v", res.Applied)
	}
	ents, _ := os.ReadDir(w.project)
	if len(ents) != 1 || ents[0].Name() != "b" {
		t.Errorf("the project holds %v: the temporary file of the failed write is left", ents)
	}
	if res.Complete() {
		t.Error("an apply with a failure is complete")
	}
}

// ---- the stream format ----

// TestHeaderOfABigBody: Go's tar writer carries the size of a member of 8 GiB
// or more in an extended header record. The reader accepts that record, and
// still compares the size with the manifest, so that one big file does not
// make the whole change set unreadable.
func TestHeaderOfABigBody(t *testing.T) {
	const size = 9 << 30
	e := ExportEntry{Path: "big.bin", Op: OpAdd, Type: TypeFile, Mode: 0o644, Size: size, SHA256: hashA}
	want, ok := memberHeader(e)
	if !ok {
		t.Fatal("no member header")
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(want); err != nil {
		t.Fatal(err)
	}
	// The header only: nobody writes nine gibibytes in a test.
	got, err := tar.NewReader(bytes.NewReader(buf.Bytes())).Next()
	if err != nil {
		t.Fatal(err)
	}
	if _, has := got.PAXRecords["size"]; !has {
		t.Fatalf("the writer did not use a size record: %v", got.PAXRecords)
	}
	if err := checkHeader(got, want); err != nil {
		t.Errorf("a big body is refused: %v", err)
	}
	// The size record says nothing the manifest does not: another size is refused.
	other := *want
	other.Size = size + 1
	if err := checkHeader(got, &other); err == nil {
		t.Error("a size that is not the manifest's was accepted")
	}
	// Other extended records are still refused.
	got.PAXRecords = map[string]string{"size": "9663676416", "GNU.sparse.major": "1"}
	if err := checkHeader(got, want); err == nil {
		t.Error("a sparse record was accepted")
	}
}

// ---- the one-file form ----

func TestSaveFileRefusesALongerStream(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "x.changes")
	err := SaveFile(dest, []byte("{}"), []byte("{}"), strings.NewReader("0123456789"), 4)
	if err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("a stream longer than its size: %v", err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Errorf("the failed save left %v", ents)
	}
	// Exactly the size is fine.
	if err := SaveFile(dest, []byte("{}"), []byte("{}"), strings.NewReader("0123"), 4); err != nil {
		t.Errorf("a stream of its size: %v", err)
	}
	// And one shorter is still refused.
	if err := SaveFile(filepath.Join(dir, "y"), []byte("{}"), []byte("{}"), strings.NewReader("01"), 4); err == nil {
		t.Error("a stream shorter than its size")
	}
}

// fileWith writes a tar of three members, the third with a header the test
// chooses, and returns its path.
func fileWith(t *testing.T, third *tar.Header, body string, closeIt bool) string {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, m := range [][2]string{{FileImportMember, "{}"}, {FileRecordMember, "{}"}} {
		tw.WriteHeader(&tar.Header{Name: m[0], Typeflag: tar.TypeReg, Size: int64(len(m[1])), Mode: 0o600})
		tw.Write([]byte(m[1]))
	}
	if err := tw.WriteHeader(third); err != nil {
		t.Fatal(err)
	}
	if body != "" {
		tw.Write([]byte(body))
	}
	if closeIt {
		tw.Close()
	} else {
		tw.Flush()
	}
	p := filepath.Join(t.TempDir(), "f.changes")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestOpenFileRefusesSparseAndLyingMembers: a member that claims far more
// bytes than the file holds (a sparse member in the PAX form reads as zeros
// for as long as it claims), a member with an extended record that changes
// what it is, and a GNU header, are refused when the file is opened, before
// anything reads the stream.
func TestOpenFileRefusesSparseAndLyingMembers(t *testing.T) {
	ok := fileWith(t, &tar.Header{Name: FileStreamMember, Typeflag: tar.TypeReg, Size: 3, Mode: 0o600}, "abc", true)
	if _, err := OpenFile(ok); err != nil {
		t.Fatalf("a plain file: %v", err)
	}
	for name, p := range map[string]string{
		"claims 1 TiB":   fileWith(t, &tar.Header{Name: FileStreamMember, Typeflag: tar.TypeReg, Size: 1 << 40, Mode: 0o600, Format: tar.FormatPAX}, "", false),
		"claims a bit":   fileWith(t, &tar.Header{Name: FileStreamMember, Typeflag: tar.TypeReg, Size: 5000, Mode: 0o600}, "", false),
		"a PAX record":   fileWith(t, &tar.Header{Name: FileStreamMember, Typeflag: tar.TypeReg, Size: 3, Mode: 0o600, Format: tar.FormatPAX, PAXRecords: map[string]string{"comment": "x"}}, "abc", true),
		"a GNU header":   fileWith(t, &tar.Header{Name: FileStreamMember, Typeflag: tar.TypeReg, Size: 3, Mode: 0o600, Format: tar.FormatGNU}, "abc", true),
		"not regular":    fileWith(t, &tar.Header{Name: FileStreamMember, Typeflag: tar.TypeSymlink, Linkname: "x", Mode: 0o600}, "", true),
		"short of block": fileWith(t, &tar.Header{Name: FileStreamMember, Typeflag: tar.TypeReg, Size: 4000, Mode: 0o600}, strings.Repeat("x", 100), false),
	} {
		if _, err := OpenFile(p); err == nil {
			t.Errorf("%s: OpenFile accepted it", name)
		}
	}
}

// TestOpenFileStreamIsTheFileThatWasOpened: a file replaced between the open
// and the read of its stream is not read.
func TestOpenFileStreamIsTheFileThatWasOpened(t *testing.T) {
	p := fileWith(t, &tar.Header{Name: FileStreamMember, Typeflag: tar.TypeReg, Size: 3, Mode: 0o600}, "abc", true)
	set, err := OpenFile(p)
	if err != nil {
		t.Fatal(err)
	}
	r, err := set.OpenStream()
	if err != nil {
		t.Fatalf("the file as it was: %v", err)
	}
	b, _ := io.ReadAll(r)
	r.Close()
	if string(b) != "abc" {
		t.Errorf("stream %q", b)
	}
	other := fileWith(t, &tar.Header{Name: FileStreamMember, Typeflag: tar.TypeReg, Size: 3, Mode: 0o600}, "xyz", true)
	if err := os.Rename(other, p); err != nil {
		t.Fatal(err)
	}
	if r, err := set.OpenStream(); err == nil {
		r.Close()
		t.Error("the stream of a file that was replaced was opened")
	}
}

// ---- the spool ----

func TestSaveExportIsBounded(t *testing.T) {
	w := newWorld(t)
	b := w.build(t, sampleSpec(w))
	sp := NewSpool(filepath.Join(t.TempDir(), "spool"))
	sp.MaxStreamBytes = int64(len(b.stream)) - 1
	err := sp.SaveExport(w.session, 1, b.env, bytes.NewReader(b.stream))
	if !errors.Is(err, ErrSpool) || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("a stream over the limit: %v", err)
	}
	ents, _ := os.ReadDir(SpoolSessionDir(sp.Path(), w.session))
	if len(ents) != 0 {
		t.Errorf("the refused stream left %v", ents)
	}
	// At the limit, it is kept.
	sp.MaxStreamBytes = int64(len(b.stream))
	if err := sp.SaveExport(w.session, 1, b.env, bytes.NewReader(b.stream)); err != nil {
		t.Errorf("a stream of the limit's size: %v", err)
	}
	// An endless stream stops at the limit.
	sp.MaxStreamBytes = 1 << 20
	endless := io.MultiReader(bytes.NewReader(b.stream), zeros{})
	if err := sp.SaveExport(w.session, 2, b.env, endless); !errors.Is(err, ErrSpool) {
		t.Errorf("an endless stream: %v", err)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// ---- modes ----

func modeOf0(t *testing.T, path string) fs.FileMode {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode()
}

// TestAModificationNeverWidensAccess: a private file the sandbox edited is
// still private afterwards, and an addition gets the umask of the user.
func TestAModificationNeverWidensAccess(t *testing.T) {
	for _, c := range []struct {
		name         string
		host         fs.FileMode
		exe          bool
		want         fs.FileMode
		plannedWants fs.FileMode
	}{
		{"private", 0o600, false, 0o600, 0o600},
		{"private, made executable", 0o600, true, 0o700, 0o700},
		{"readable", 0o644, false, 0o644, 0o644},
		{"readable, made executable", 0o644, true, 0o744, 0o744},
		{"group only", 0o640, false, 0o640, 0o640},
		{"executable", 0o755, true, 0o755, 0o755},
		{"executable, made plain", 0o755, false, 0o644, 0o644},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			w.write("f", "old")
			if err := os.Chmod(filepath.Join(w.project, "f"), c.host); err != nil {
				t.Fatal(err)
			}
			e := fileEntry("f", "new", OpModify)
			e.BaseSHA256 = sum([]byte("old"))
			if c.exe {
				e.Mode = 0o755
			}
			v := w.verified(t, spec{imp: []ImportEntry{importFile("f", "old")}, entries: []ExportEntry{e}, bodies: map[string][]byte{"f": []byte("new")}})
			plan, res := w.apply(t, v, PlanOptions{})
			if len(res.Applied) != 1 {
				t.Fatalf("result: %+v", res)
			}
			if got := find(plan, "f").Mode; got != c.plannedWants {
				t.Errorf("planned mode %v, want %v", got, c.plannedWants)
			}
			if got := modeOf0(t, filepath.Join(w.project, "f")); got != c.want || w.read("f") != "new" {
				t.Errorf("mode %v, want %v", got, c.want)
			}
		})
	}
}

func TestAnAdditionGetsTheUmask(t *testing.T) {
	for _, c := range []struct {
		umask fs.FileMode
		exe   bool
		want  fs.FileMode
	}{
		{0o022, false, 0o644},
		{0o022, true, 0o755},
		{0o077, false, 0o600},
		{0o077, true, 0o700},
		{0o027, true, 0o750},
		{0, false, 0o644},
	} {
		w := newWorld(t)
		e := fileEntry("f", "x", OpAdd)
		if c.exe {
			e.Mode = 0o755
		}
		v := w.verified(t, spec{entries: []ExportEntry{e}, bodies: map[string][]byte{"f": []byte("x")}})
		plan, err := v.Plan(w.project, PlanOptions{})
		if err != nil {
			t.Fatal(err)
		}
		umask := c.umask
		if _, err := Apply(t.Context(), plan, ApplyOptions{geteuid: func() int { return 1000 }, umask: func() fs.FileMode { return umask }}); err != nil {
			t.Fatal(err)
		}
		if got := modeOf0(t, filepath.Join(w.project, "f")); got != c.want {
			t.Errorf("umask %03o, executable %v: mode %v, want %v", c.umask, c.exe, got, c.want)
		}
	}
}

// TestProcessUmask reads the umask of the process without changing it: files
// that another goroutine creates while it is read get the mode the umask
// gives, never the stricter one that a set-and-restore would show for a
// moment.
func TestProcessUmask(t *testing.T) {
	old := syscall.Umask(0o027)
	defer syscall.Umask(old)
	if got := processUmask(); got != 0o027 {
		t.Fatalf("umask %o, want 027", got)
	}
	if got := umaskBySetting(); got != 0o027 {
		t.Fatalf("the fallback reads %o, want 027", got)
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				processUmask()
			}
		}
	}()
	dir := t.TempDir()
	for i := 0; i < 3000; i++ {
		p := filepath.Join(dir, strconv.Itoa(i))
		if err := os.WriteFile(p, nil, 0o666); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o640 {
			close(stop)
			<-done
			t.Fatalf("a file created while the umask was read has mode %v, want -rw-r-----", fi.Mode().Perm())
		}
	}
	close(stop)
	<-done
}

func TestParseUmask(t *testing.T) {
	for _, c := range []struct {
		in   string
		want fs.FileMode
		ok   bool
	}{
		{"Name:\tx\nUmask:\t0022\nState:\tS\n", 0o022, true},
		{"Umask:\t077", 0o077, true},
		{"Umask:\t0\n", 0, true},
		{"Name:\tx\n", 0, false},
		{"Umask:\tzz\n", 0, false},
		{"Umask:\t01777\n", 0, false},
		{"", 0, false},
	} {
		got, ok := parseUmask([]byte(c.in))
		if got != c.want || ok != c.ok {
			t.Errorf("%q: %o, %v; want %o, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

// ---- a set that is not whole ----

func TestATruncatedChangeSetIsNotComplete(t *testing.T) {
	w := newWorld(t)
	s := spec{
		entries: []ExportEntry{fileEntry("a", "x", OpAdd)},
		bodies:  map[string][]byte{"a": []byte("x")},
		mutateExport: func(m *Export) {
			m.Status, m.Reasons, m.Omitted = StatusTruncated, []string{receipt.DiffReasonEntries}, 7
		},
	}
	v := w.verified(t, s)
	plan, res := w.apply(t, v, PlanOptions{})
	if !plan.Truncated || plan.Omitted != 7 {
		t.Errorf("plan: truncated %v, omitted %d", plan.Truncated, plan.Omitted)
	}
	if len(res.Applied) != 1 || len(res.Skipped)+len(res.Conflicts)+len(res.Removed)+len(res.Kept)+len(res.Failed) != 0 {
		t.Fatalf("result: %+v", res)
	}
	if !res.Truncated || res.Omitted != 7 || res.Complete() {
		t.Errorf("a truncated change set, applied whole, is complete: %+v", res)
	}
	// The same entry in a complete set is complete.
	w2 := newWorld(t)
	_, res2 := w2.apply(t, w2.verified(t, spec{entries: s.entries, bodies: s.bodies}), PlanOptions{})
	if res2.Truncated || !res2.Complete() {
		t.Errorf("a complete set: %+v", res2)
	}
}

// TestOpenFileNeverBlocksAndNeverFollowsALink: a named pipe given as the
// change-set file is refused at once (opening it for reading would wait for
// a writer for ever), and so is a link, even to a good file.
func TestOpenFileNeverBlocksAndNeverFollowsALink(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("no named pipes here: %v", err)
	}
	good := fileWith(t, &tar.Header{Name: FileStreamMember, Typeflag: tar.TypeReg, Size: 3, Mode: 0o600}, "abc", true)
	if _, err := OpenFile(good); err != nil {
		t.Fatalf("the plain file: %v", err)
	}
	linkPath := filepath.Join(dir, "link")
	if err := os.Symlink(good, linkPath); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]string{"a named pipe": fifo, "a link to a good file": linkPath} {
		done := make(chan error, 1)
		go func() {
			_, err := OpenFile(p)
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s: OpenFile accepted it", name)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s: OpenFile is stuck", name)
			// Let the stuck open end, so that the goroutine does not outlive the test.
			if w, err := os.OpenFile(p, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
				w.Close()
			}
		}
	}
}
