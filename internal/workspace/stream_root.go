package workspace

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/camilbenameur/sandmeter/internal/changeset"
)

// ErrBadStream is the error of a project or delta stream that holds
// something no client of this package writes: a name that is not a clean
// relative path, names out of order, an entry below a symbolic link, a hard
// link, a device, a sparse file, an extended header, a link target that is
// not text. The stream is refused whole.
var ErrBadStream = errors.New("invalid project stream")

// vetted re-reads a tar stream that a client sent and hands the extractor an
// equivalent stream that holds only what Pack writes.
//
// The extractor is built to survive any archive, and does. This reader makes
// the stronger statement that matters here: the project of a user reaches the
// layer as exactly the entries the client's packer produces, so that a hand
// made archive cannot lean on the extractor's leniency (it turns an absolute
// name into a relative one, resolves a name behind a link, and creates the
// directories an entry needs). Each header is checked and re-encoded, and
// the body of a regular file is copied through; nothing else of the sender's
// bytes (extended attributes, PAX records of other kinds, owner names)
// reaches the extractor.
//
// Invariant: every name is a clean relative path that passes
// changeset.CheckPath (a directory may carry one trailing slash), the names
// are strictly ascending as bytes, so each is listed once and after its
// parent, and none lies below a symbolic link. Only regular files,
// directories and symbolic links pass.
type vetted struct {
	g      *guarded
	tr     *tar.Reader
	tw     *tar.Writer
	out    bytes.Buffer
	inBody bool
	done   bool
	err    error
	last   string
	have   bool
	// leaves are the names of the stream that are not directories, and dirs
	// the directories that are known to hold entries: the ones of the stream
	// and the ones of the layer a delta applies to, once checked.
	leaves  map[string]string
	dirs    map[string]struct{}
	entries int
	// layer, when it is set, gives the type of what the layer holds at a
	// path (a delta applies to a layer that holds a project).
	layer func(path string) (typ string, ok bool)
}

func newVetted(g *guarded) *vetted {
	v := &vetted{g: g, tr: tar.NewReader(g), leaves: map[string]string{}, dirs: map[string]struct{}{}}
	v.tw = tar.NewWriter(&v.out)
	return v
}

// headerAllowance is the most a reader may take from a stream to find the
// next entry: the header, the extended header with a name and a link target
// of the longest sizes a manifest allows, and the padding of the body before
// it. A header chain of any other size is not one a client writes.
const headerAllowance = 4*changeset.MaxPathBytes + 4<<10

// guarded is the reader every stream of a client goes through before it
// reaches a tar reader: it checks the context on every read, and it never
// reads past a limit.
//
// The tar reader loops over consecutive extended headers (PAX and GNU long
// names) without returning an entry, and nothing the extractor counts, which
// is entries and bytes written, moves while it does. A client that sends such
// headers without end would keep a worker reading, at the speed of its link,
// whatever the budget says, and a session abort would not free the worker.
// The limit is set before each header chain and before the header of a delta
// is read, and a body is bounded by the size its header announces.
//
// Checking the context before a read does not free a worker that is already
// blocked in one, which is what a client that sends a header and then stalls
// causes. When the reader can set a read deadline (a net.Conn, a pipe), the
// guard sets one in the past as soon as the context ends, which wakes the
// blocked read; a reader that cannot is the caller's to close or to give a
// deadline of its own.
type guarded struct {
	ctx   context.Context
	r     io.Reader
	read  int64
	limit int64
	stop  func() bool
}

// deadlineSetter is what a reader offers when it can be woken from a blocked
// read, as a net.Conn does.
type deadlineSetter interface{ SetReadDeadline(time.Time) error }

// newGuarded returns the guard of r. The caller calls release when it is done
// with the stream.
func newGuarded(ctx context.Context, r io.Reader) *guarded {
	g := &guarded{ctx: ctx, r: r, limit: math.MaxInt64}
	if d, ok := r.(deadlineSetter); ok {
		g.stop = context.AfterFunc(ctx, func() { _ = d.SetReadDeadline(time.Unix(1, 0)) })
	}
	return g
}

// release ends the watch of the context.
func (g *guarded) release() {
	if g.stop != nil {
		g.stop()
	}
}

// allow lets the next n bytes through, and no more, until it is called again.
func (g *guarded) allow(n int64) { g.limit = g.read + n }

// Read implements io.Reader.
func (g *guarded) Read(p []byte) (int, error) {
	if err := g.ctx.Err(); err != nil {
		return 0, err
	}
	room := g.limit - g.read
	if room <= 0 {
		return 0, fmt.Errorf("%w: the stream went on for more than an entry or a header can take without describing an entry; %w", ErrBadStream, ErrLimit)
	}
	if int64(len(p)) > room {
		p = p[:room]
	}
	n, err := g.r.Read(p)
	g.read += int64(n)
	if err != nil && !errors.Is(err, io.EOF) {
		if cerr := g.ctx.Err(); cerr != nil {
			// A read woken by the deadline of the abort is the abort.
			return n, cerr
		}
	}
	return n, err
}

// Read implements io.Reader.
func (v *vetted) Read(p []byte) (int, error) {
	for v.out.Len() == 0 {
		if v.err != nil {
			return 0, v.err
		}
		if v.done {
			return 0, io.EOF
		}
		v.step()
	}
	return v.out.Read(p)
}

// bodyChunk is how much of a body is copied between two reads of the
// extractor.
const bodyChunk = 64 << 10

func (v *vetted) step() {
	if v.inBody {
		// A body is as long as its header said, and the header was checked
		// against the budget by the extractor before the body is asked for.
		v.g.allow(math.MaxInt64 - v.g.read)
		_, err := io.CopyN(v.tw, v.tr, bodyChunk)
		switch {
		case errors.Is(err, io.EOF):
			v.inBody = false
		case err != nil:
			v.err = fmt.Errorf("read the archive: %w", err)
		}
		return
	}
	v.g.allow(headerAllowance)
	hdr, err := v.tr.Next()
	if errors.Is(err, io.EOF) {
		if err := v.tw.Close(); err != nil {
			v.err = err
			return
		}
		v.done = true
		return
	}
	if err != nil {
		v.err = fmt.Errorf("read the archive: %w", err)
		return
	}
	clean, err := v.check(hdr)
	if err != nil {
		v.err = err
		return
	}
	v.entries++
	if err := v.tw.WriteHeader(clean); err != nil {
		v.err = fmt.Errorf("%w: %v", ErrBadStream, err)
		return
	}
	v.inBody = clean.Typeflag == tar.TypeReg
}

func badStream(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrBadStream, fmt.Sprintf(format, args...))
}

// quoted returns a name as it goes into a message.
func quoted(s string) string { return strconv.Quote(clip(s)) }

// check vets one header and returns the header to hand on.
func (v *vetted) check(h *tar.Header) (*tar.Header, error) {
	name := h.Name
	switch h.Typeflag {
	case tar.TypeReg:
	case tar.TypeDir:
		name = strings.TrimSuffix(name, "/")
	case tar.TypeSymlink:
	case tar.TypeLink:
		return nil, badStream("%s is a hard link: a project holds none, and a hard link would let a name reach a file the project does not name", quoted(h.Name))
	case tar.TypeChar, tar.TypeBlock:
		return nil, badStream("%s is a device", quoted(h.Name))
	case tar.TypeFifo:
		return nil, badStream("%s is a FIFO", quoted(h.Name))
	case tar.TypeGNUSparse:
		return nil, badStream("%s is a sparse file", quoted(h.Name))
	default:
		return nil, badStream("%s has the type %q, which a project does not hold", quoted(h.Name), string(h.Typeflag))
	}
	for k := range h.PAXRecords {
		if strings.HasPrefix(k, "GNU.sparse.") {
			return nil, badStream("%s is stored as a sparse file", quoted(h.Name))
		}
	}
	if err := changeset.CheckPath(name); err != nil {
		return nil, badStream("the name %s is refused: %v", quoted(h.Name), err)
	}
	if v.have && name <= v.last {
		return nil, badStream("the name %s is not after %s: names must be listed once, in the order of their bytes", quoted(name), quoted(v.last))
	}
	v.have, v.last = true, name
	if err := v.checkAncestors(name); err != nil {
		return nil, err
	}
	if h.Uid < 0 || h.Gid < 0 {
		return nil, badStream("%s has a negative owner", quoted(name))
	}
	out := &tar.Header{
		Typeflag: h.Typeflag,
		Name:     name,
		Mode:     h.Mode & 0o7777,
		Uid:      h.Uid,
		Gid:      h.Gid,
		ModTime:  h.ModTime,
		Format:   tar.FormatPAX,
	}
	switch h.Typeflag {
	case tar.TypeDir:
		out.Name += "/"
	case tar.TypeSymlink:
		target := h.Linkname
		if target == "" || len(target) > changeset.MaxPathBytes || !utf8.ValidString(target) || strings.IndexByte(target, 0) >= 0 {
			return nil, badStream("the target of %s is not text a manifest can carry", quoted(name))
		}
		out.Linkname = target
		v.leaves[name] = "symbolic link"
	default:
		if h.Size < 0 {
			return nil, badStream("%s has a negative size", quoted(name))
		}
		out.Size = h.Size
		v.leaves[name] = "file"
	}
	if h.Typeflag == tar.TypeDir {
		v.dirs[name] = struct{}{}
	}
	return out, nil
}

// checkAncestors refuses a name that lies below something that is not a
// directory: an entry of the stream, or, for a delta, what the layer holds.
//
// Invariant: an entry is written at the path it names and nowhere else. The
// extractor follows a link that is already in the layer when it replaces what
// is below it (the walk stays inside the layer, but it does not stay on the
// path), so a delta that names a/x with a -> sub in the layer would write
// sub/x. No client of this package sends that, because its walk found a to
// be a link and sent no entry below it.
func (v *vetted) checkAncestors(name string) error {
	var chain []string
	for a := parentOf(name); a != ""; a = parentOf(a) {
		if what, ok := v.leaves[a]; ok {
			return badStream("%s lies below the %s %s", quoted(name), what, quoted(a))
		}
		if _, ok := v.dirs[a]; ok {
			break // checked with the entry that made it known
		}
		if v.layer != nil {
			if typ, ok := v.layer(a); ok && typ != changeset.TypeDir {
				return badStream("%s lies below %s, which the project holds as a %s and the delta does not replace", quoted(name), quoted(a), typ)
			}
		}
		chain = append(chain, a)
	}
	for _, a := range chain {
		v.dirs[a] = struct{}{}
	}
	return nil
}
