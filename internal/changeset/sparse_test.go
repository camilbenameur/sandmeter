package changeset

import (
	"archive/tar"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// rawBlockHeader builds one USTAR header block by hand.
func rawBlockHeader(name string, typeflag byte, size int64) []byte {
	b := make([]byte, 512)
	copy(b[0:], name)
	copy(b[100:], "0000600\x00")
	copy(b[108:], "0000000\x00")
	copy(b[116:], "0000000\x00")
	copy(b[124:], fmt.Sprintf("%011o\x00", size))
	copy(b[136:], "00000000000\x00")
	b[156] = typeflag
	copy(b[257:], "ustar\x0000")
	copy(b[148:], "        ")
	total := 0
	for _, c := range b {
		total += int(c)
	}
	copy(b[148:], fmt.Sprintf("%06o\x00 ", total))
	return b
}

// paxRecord returns one record of an extended header: its length in decimal
// (counting its own digits), a space, key=value and a newline.
func paxRecord(k, v string) string {
	rest := " " + k + "=" + v + "\n"
	n := len(rest)
	for len(fmt.Sprint(n))+len(rest) != n {
		n = len(fmt.Sprint(n)) + len(rest)
	}
	return fmt.Sprintf("%d%s", n, rest)
}

// TestOpenFileRefusesAPAXSparseMember: the member "changes" is a PAX sparse
// member of 2^50 bytes whose real content is a few bytes. Go's reader
// expands it as zeros for as long as it is asked, and a check of the set
// would read them all; the file is refused when it is opened. The test
// builds the member by hand (Go's writer cannot) and first checks that the
// reader does see a huge member, so that the refusal is the package's own.
func TestOpenFileRefusesAPAXSparseMember(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, m := range [][2]string{{FileImportMember, "{}"}, {FileRecordMember, "{}"}} {
		tw.WriteHeader(&tar.Header{Name: m[0], Typeflag: tar.TypeReg, Size: int64(len(m[1])), Mode: 0o600})
		tw.Write([]byte(m[1]))
	}
	tw.Flush()
	recs := paxRecord("GNU.sparse.major", "0") + paxRecord("GNU.sparse.minor", "1") + paxRecord("GNU.sparse.name", FileStreamMember) +
		paxRecord("GNU.sparse.realsize", "1125899906842624") + paxRecord("GNU.sparse.numblocks", "1") + paxRecord("GNU.sparse.map", "0,0")
	buf.Write(rawBlockHeader("PaxHeaders/changes", 'x', int64(len(recs))))
	buf.WriteString(recs)
	buf.Write(make([]byte, (512-len(recs)%512)%512))
	buf.Write(rawBlockHeader("changes", '0', 0))
	buf.Write(make([]byte, 1024))

	tr := tar.NewReader(bytes.NewReader(buf.Bytes()))
	var last *tar.Header
	for {
		h, err := tr.Next()
		if err != nil {
			t.Fatalf("the hand-made file does not read as a tar: %v", err)
		}
		last = h
		if h.Name == FileStreamMember {
			break
		}
	}
	if last.Size != 1<<50 {
		t.Fatalf("the reader sees a member of %d bytes, not a sparse one", last.Size)
	}
	p := filepath.Join(t.TempDir(), "sparse.changes")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFile(p); err == nil {
		t.Error("OpenFile accepted a PAX sparse member")
	}
}
