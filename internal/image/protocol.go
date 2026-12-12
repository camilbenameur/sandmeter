package image

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"
)

// The conversation between the process that pulls an image and the fetcher
// it starts. Everything the fetcher says goes through one stream of frames
// on its standard output: one byte for the type, four bytes for the length
// of the payload (big endian), the payload. Everything it is told goes
// through its control descriptor: one line of JSON (the request), then one
// line per command.
//
// The fetcher talks to a registry and decompresses what comes back; the
// process that started it is the one that trusts nothing it says. This file
// is what both of them know of the conversation, and it imports no code that
// speaks to a registry: the parent links it too.

// Frame types.
const (
	// frameHello is the first frame of every stream, and has no payload. A
	// fetcher sends it once it has narrowed itself and before it reads the
	// request, so that the parent knows that what it started is a fetcher
	// and not a program that ran its own main with an argument it does not
	// know.
	frameHello byte = 'H'
	// frameIndex carries the raw bytes of an image index, when the reference
	// resolved to one. At most maxDocFrame bytes.
	frameIndex byte = 'I'
	// frameManifest carries the raw bytes of the manifest of the image
	// itself. At most maxDocFrame bytes.
	frameManifest byte = 'M'
	// frameConfig carries the raw bytes of the image configuration. At most
	// maxDocFrame bytes.
	frameConfig byte = 'C'
	// frameLayerStart opens the stream of one layer: the payload is its
	// position in the manifest, four bytes.
	frameLayerStart byte = 'L'
	// frameLayerData carries a chunk, at most maxDataFrame bytes, of the
	// uncompressed tar of the layer that was started.
	frameLayerData byte = 'D'
	// frameLayerEnd closes the stream of a layer. No payload.
	frameLayerEnd byte = 'E'
	// frameError carries the text of why the fetcher stopped, at most
	// maxErrorFrame bytes. It is the last frame.
	frameError byte = 'X'
	// frameDone says that the fetcher was told it was finished and has
	// nothing more to say. No payload. It is the last frame.
	frameDone byte = 'Z'
)

// Bounds of the frames.
const (
	maxDocFrame   = 4 << 20
	maxDataFrame  = 64 << 10
	maxErrorFrame = 4 << 10
	// maxRequest bounds the request line: a BPF program of at most 4096
	// instructions, as base64, with room for the rest.
	maxRequest = 128 << 10
)

// limitOf returns the largest payload a frame of the type may carry, and
// false for a byte that is not a frame type.
func limitOf(typ byte) (int, bool) {
	switch typ {
	case frameIndex, frameManifest, frameConfig:
		return maxDocFrame, true
	case frameLayerStart:
		return 4, true
	case frameLayerData:
		return maxDataFrame, true
	case frameError:
		return maxErrorFrame, true
	case frameLayerEnd, frameDone, frameHello:
		return 0, true
	}
	return 0, false
}

// writeFrame writes one frame. The header and the payload go in one write,
// so that a reader never sees a header without its payload from this side.
func writeFrame(w io.Writer, typ byte, payload []byte) error {
	max, ok := limitOf(typ)
	if !ok || len(payload) > max {
		return fmt.Errorf("frame %q of %d bytes is not one of the protocol", typ, len(payload))
	}
	buf := make([]byte, 5+len(payload))
	buf[0] = typ
	binary.BigEndian.PutUint32(buf[1:], uint32(len(payload)))
	copy(buf[5:], payload)
	_, err := w.Write(buf)
	return err
}

// errProtocol is the error of a stream that does not follow the rules of
// the protocol: a byte that is no type, a length over the bound of its
// type. The other side is not to be believed any further.
var errProtocol = errors.New("the fetcher broke the protocol")

// frameReader reads frames and holds each one to the bound of its type
// before it allocates anything for it.
type frameReader struct {
	r   io.Reader
	hdr [5]byte
	buf []byte
}

func newFrameReader(r io.Reader) *frameReader {
	return &frameReader{r: r, buf: make([]byte, 0, maxDataFrame)}
}

// next returns the following frame. The payload is valid until the next
// call. A stream that ends between two frames is io.EOF; one that ends
// inside a frame is io.ErrUnexpectedEOF.
func (f *frameReader) next() (typ byte, payload []byte, err error) {
	if _, err := io.ReadFull(f.r, f.hdr[:]); err != nil {
		return 0, nil, err
	}
	typ = f.hdr[0]
	max, ok := limitOf(typ)
	if !ok {
		return 0, nil, fmt.Errorf("%w: %#x is not a frame type", errProtocol, typ)
	}
	n := binary.BigEndian.Uint32(f.hdr[1:])
	if uint64(n) > uint64(max) {
		return 0, nil, fmt.Errorf("%w: a frame %q of %d bytes, at most %d", errProtocol, typ, n, max)
	}
	if typ == frameLayerStart && n != 4 {
		return 0, nil, fmt.Errorf("%w: a layer start of %d bytes", errProtocol, n)
	}
	if int(n) > cap(f.buf) {
		f.buf = make([]byte, 0, n)
	}
	f.buf = f.buf[:n]
	if _, err := io.ReadFull(f.r, f.buf); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return 0, nil, err
	}
	return typ, f.buf, nil
}

// request is the first line on the control descriptor: what to fetch and
// under what limits.
type request struct {
	// Ref is the canonical key of the reference (Reference.Key): the name
	// and the digest, or the name and the tag.
	Ref string `json:"ref"`
	// OS and Architecture are the platform to resolve an index to.
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	// PlainHTTP is true only in tests: the registry may be spoken to
	// without TLS.
	PlainHTTP bool `json:"plain_http,omitempty"`
	// MaxLayers bounds the layers of the manifest.
	MaxLayers int `json:"max_layers"`
	// HeaderTimeoutMS and IdleTimeoutMS are the time a registry has to
	// answer with response headers, and the time any body may stay silent.
	HeaderTimeoutMS int64 `json:"header_timeout_ms"`
	IdleTimeoutMS   int64 `json:"idle_timeout_ms"`
	// Filter is the BPF program of the syscall filter the fetcher installs
	// on itself before it speaks to anybody, in the kernel's layout, or
	// empty for none.
	Filter []byte `json:"filter,omitempty"`
	// MaxTasks, when it is not zero, is the number of processes and threads
	// the fetcher's id may have, as a limit of the kernel. It is set when the
	// fetcher runs under an id of its own, because the kernel counts the
	// tasks of an id and not of a process: under the id of a user, who has
	// many, the limit would stop the fetcher from starting a thread.
	MaxTasks int `json:"max_tasks,omitempty"`
}

// fetchMaxTasks is the limit that the parent asks for. A fetcher has a few
// dozen threads, and the pulls that run at once share the id: this is above
// all of them and far below what a fork bomb needs.
const fetchMaxTasks = 4096

// The commands after the request, one per line.
const (
	// cmdLayer is followed by a position: stream that layer.
	cmdLayer = "layer"
	// cmdEnd says that the parent has everything it wants.
	cmdEnd = "end"
)

// readLine reads one line of at most max bytes, without its newline.
func readLine(r *bufio.Reader, max int) ([]byte, error) {
	var line []byte
	for {
		chunk, err := r.ReadSlice('\n')
		line = append(line, chunk...)
		if len(line) > max+1 {
			return nil, fmt.Errorf("a line of more than %d bytes", max)
		}
		if err == nil {
			return bytes.TrimSuffix(line, []byte("\n")), nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) && len(line) > 0 {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
}

// durationMS turns a number of milliseconds of a request into a duration.
func durationMS(ms int64, fallback time.Duration) time.Duration {
	if ms <= 0 {
		return fallback
	}
	return time.Duration(ms) * time.Millisecond
}

func layerCommand(i int) []byte { return []byte(cmdLayer + " " + strconv.Itoa(i) + "\n") }
