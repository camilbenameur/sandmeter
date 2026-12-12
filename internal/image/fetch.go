package image

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/exit"
	"github.com/camilbenameur/sandmeter/internal/hidden/entry"
)

// This file is the fetcher, the only code of the package that links the
// registry client and the only place where bytes that a registry sent are
// parsed or decompressed. A test fails if another non-test file of the
// package imports the registry module.
//
// The fetcher runs as a process of its own, started by Store.Pull, under an
// id that owns nothing (the id base plus 65,536) when its parent is root,
// and it refuses to run as root. It has no access to the store: what it
// fetches goes back to its parent as frames on its standard output, and
// the parent decides what any of it is worth. What it has itself is what
// a compromised registry client could use, which is why it narrows itself
// before it opens a connection: no new privileges, not dumpable, no core
// files, no file it could write (it writes to a pipe only), few descriptors,
// and the syscall filter its parent chose.

// FetchMain is the hidden entry point entry.Fetch: the process that talks to
// a registry and decompresses what it answers. Those are the bytes of a
// stranger, so the work is done here, without privilege and under an id of
// its own, and never in a root process: the entry point refuses to run as
// root. What it fetched goes back to its parent as a stream of frames on its
// standard output.
//
// It never returns. It refuses to run without the handshake on its control
// descriptor.
func FetchMain() {
	// Invariant: the fetcher holds no descriptor but the three of a process
	// and its control channel. A process that starts the binary may have
	// left others open that it did not mark close-on-exec (a socket that an
	// init system passed to it, a listener): a compromised registry client
	// would find them. Nothing has been opened yet, so nothing of the
	// runtime's is closed.
	closeInherited(entry.ControlFD + 1)
	ctl := entry.MustAccept(entry.ControlFD, entry.Fetch)
	err := runFetch(ctl, os.Stdout, realHooks())
	if err == nil {
		os.Exit(exit.OK)
	}
	if errors.Is(err, errRoot) {
		fmt.Fprintf(os.Stderr, "sandmeter: %v\n", err)
		os.Exit(exit.Failure)
	}
	// The last frame says why; the status says that it failed. A write
	// that fails here changes nothing: the parent already knows.
	text := err.Error()
	if len(text) > maxErrorFrame {
		text = text[:maxErrorFrame]
	}
	_ = writeFrame(os.Stdout, frameError, []byte(text))
	fmt.Fprintf(os.Stderr, "sandmeter: image fetch: %v\n", err)
	os.Exit(exit.Failure)
}

// closeInherited closes every descriptor from first up that the process
// inherited. The Go runtime opens descriptors of its own, an epoll instance
// and an eventfd, as soon as anything in the program needs the network
// poller, and it may have done so before this runs (a goroutine of an init
// function, a timer): closing those makes the runtime stop with "epollwait
// failed with 9". They are not what an earlier process left behind, and they
// reach no file, so they are kept. Everything else above first goes.
func closeInherited(first uint) {
	names, err := fdNames()
	if err != nil {
		// Without /proc, close what a process is likely to have, up to the
		// usual limit of descriptors.
		for fd := first; fd < 1024; fd++ {
			_ = unix.Close(int(fd))
		}
		return
	}
	for _, name := range names {
		fd, err := strconv.Atoi(name)
		if err != nil || fd < 0 || uint(fd) < first {
			continue
		}
		target, err := os.Readlink("/proc/self/fd/" + name)
		if err != nil {
			// The descriptor that read the directory is gone already.
			continue
		}
		if target == "anon_inode:[eventpoll]" || target == "anon_inode:[eventfd]" {
			continue
		}
		_ = unix.Close(fd)
	}
}

// fdNames lists the descriptors of the process.
func fdNames() ([]string, error) {
	d, err := os.Open("/proc/self/fd")
	if err != nil {
		return nil, err
	}
	defer d.Close()
	return d.Readdirnames(-1)
}

// errRoot is the error of a fetcher started with uid 0.
var errRoot = errors.New("the image fetcher does not run as root: it parses what a registry sends, and sandmeter starts it under the id of an account that owns nothing; with no id base there is none, so run the pull as a user, or set id_base in the operator file")

// hooks are the process-wide steps of the fetcher, so that a test can run
// the rest of it inside its own process.
type hooks struct {
	// euid returns the effective user id.
	euid func() int
	// restrict narrows the process: environment, privileges, limits.
	restrict func() error
	// filter installs the syscall filter on every thread.
	filter func(prog []byte) error
	// limitTasks bounds the processes and threads of the id the fetcher runs
	// under.
	limitTasks func(n uint64) error
}

func realHooks() hooks {
	return hooks{euid: os.Geteuid, restrict: restrictProcess, filter: installFilter, limitTasks: limitTasks}
}

// restrictProcess takes from the process what a fetcher has no use for.
//
// Invariant: it runs before the first byte of the request is read, so
// before anything that came from outside has been parsed.
func restrictProcess() error {
	os.Clearenv()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("set no_new_privs: %w", err)
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("make the process non-dumpable: %w", err)
	}
	for _, l := range []struct {
		name     string
		resource int
		value    uint64
	}{
		{"core", unix.RLIMIT_CORE, 0},
		// The fetcher writes to its pipe and to nothing else: a file size
		// limit of zero keeps every regular file empty, and a pipe is not
		// a regular file, so the limit never touches its work.
		{"fsize", unix.RLIMIT_FSIZE, 0},
		{"nofile", unix.RLIMIT_NOFILE, 256},
		// The registry client and the decompressors hold a few megabytes;
		// a gigabyte of private memory is far above what a pull needs and
		// far below the machine. The cgroup of the caller, when there is
		// one, is the bound that counts.
		{"data", unix.RLIMIT_DATA, 1 << 30},
	} {
		lim := unix.Rlimit{Cur: l.value, Max: l.value}
		if err := unix.Setrlimit(l.resource, &lim); err != nil {
			return fmt.Errorf("set the %s limit: %w", l.name, err)
		}
	}
	return nil
}

// limitTasks bounds the number of tasks (processes and threads) that the id
// of the fetcher may have. The kernel counts them for the real id, over every
// process of it, which is why this is asked for only when the id is the
// fetcher's own: under the id of a user it would count that user's processes.
func limitTasks(n uint64) error {
	lim := unix.Rlimit{Cur: n, Max: n}
	if err := unix.Setrlimit(unix.RLIMIT_NPROC, &lim); err != nil {
		return fmt.Errorf("set the process limit: %w", err)
	}
	return nil
}

// installFilter installs a seccomp filter, given as the bytes of the BPF
// program in the kernel's layout, on every thread of the process.
//
// It is written out here, a few lines of the raw call, and does not use the
// package of the syscall profiles: this package must stay free of what that
// one depends on, and a fetcher that cannot install the filter its parent
// asked for must end, which is what a failure here does. no_new_privs is
// already set (restrictProcess), which the kernel requires of a process
// without CAP_SYS_ADMIN, and the flag makes the filter reach the threads
// the Go runtime has started already.
func installFilter(prog []byte) error {
	const (
		insnSize = 8
		maxInsns = 4096
	)
	if len(prog) == 0 || len(prog)%insnSize != 0 || len(prog)/insnSize > maxInsns {
		return fmt.Errorf("a syscall filter of %d bytes is not a BPF program of at most %d instructions", len(prog), maxInsns)
	}
	insns := make([]unix.SockFilter, len(prog)/insnSize)
	for i := range insns {
		b := prog[i*insnSize:]
		insns[i] = unix.SockFilter{
			Code: binary.LittleEndian.Uint16(b),
			Jt:   b[2],
			Jf:   b[3],
			K:    binary.LittleEndian.Uint32(b[4:]),
		}
	}
	fprog := unix.SockFprog{Len: uint16(len(insns)), Filter: &insns[0]}
	const setModeFilter, flagTSYNC = 1, 1
	r, _, errno := syscall.Syscall(unix.SYS_SECCOMP, setModeFilter, flagTSYNC, uintptr(unsafe.Pointer(&fprog)))
	if errno != 0 {
		return fmt.Errorf("install the syscall filter: %w", errno)
	}
	if r != 0 {
		// With the flag, a positive result is the id of a thread that
		// could not take the filter.
		return fmt.Errorf("install the syscall filter: thread %d did not take it", r)
	}
	return nil
}

// runFetch is the fetcher: it reads the request from ctl, fetches what it
// names and writes frames to out until it is told it is done.
func runFetch(ctl io.Reader, out io.Writer, h hooks) error {
	// Invariant: the registry client never runs as root, and the check is
	// the first thing that happens, before any file, descriptor or network
	// connection is opened.
	if h.euid() == 0 {
		return errRoot
	}
	if err := h.restrict(); err != nil {
		return err
	}
	// The greeting: narrowed, and about to read. What the parent started is
	// the fetcher and not some other program that ran with the argument.
	if err := writeFrame(out, frameHello, nil); err != nil {
		return fmt.Errorf("greet the parent: %w", err)
	}
	in := bufio.NewReaderSize(ctl, 4096)
	line, err := readLine(in, maxRequest)
	if err != nil {
		return fmt.Errorf("read the request: %w", err)
	}
	var req request
	if err := json.Unmarshal(line, &req); err != nil {
		return fmt.Errorf("decode the request: %w", err)
	}
	if req.MaxTasks > 0 {
		if err := h.limitTasks(uint64(req.MaxTasks)); err != nil {
			return err
		}
	}
	if len(req.Filter) > 0 {
		if err := h.filter(req.Filter); err != nil {
			return err
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ref, err := name.ParseReference(req.Ref, name.StrictValidation)
	if err != nil {
		return fmt.Errorf("reference: %w", err)
	}
	// Invariant: a registry is reached over TLS. The client chooses plain
	// HTTP by itself for names of this machine and of private networks;
	// unless the parent said that this is a test, that is an error.
	if ref.Context().Registry.Scheme() == "http" && !req.PlainHTTP {
		return fmt.Errorf("%s would be fetched over plain HTTP, which is refused", ref.Context().RegistryStr())
	}
	tr := newTransport(durationMS(req.HeaderTimeoutMS, 30*time.Second), durationMS(req.IdleTimeoutMS, 60*time.Second), req.PlainHTTP)
	tr.setRegistry(registryAddr(ref.Context().Registry))
	opts := []remote.Option{
		remote.WithContext(ctx),
		remote.WithAuth(authn.Anonymous),
		remote.WithTransport(tr),
		remote.WithPlatform(v1.Platform{OS: req.OS, Architecture: req.Architecture}),
		remote.WithUserAgent("sandmeter"),
	}

	tr.capManifests(maxDocFrame)
	desc, err := remote.Get(ref, opts...)
	if err != nil {
		return fmt.Errorf("fetch %s: %w", ref, err)
	}
	if desc.MediaType.IsIndex() {
		if err := sendDoc(out, frameIndex, desc.Manifest); err != nil {
			return err
		}
	}
	img, err := desc.Image()
	if err != nil {
		return fmt.Errorf("resolve %s to an image for %s/%s: %w", ref, req.OS, req.Architecture, err)
	}
	rawManifest, err := img.RawManifest()
	if err != nil {
		return fmt.Errorf("read the manifest: %w", err)
	}
	if err := sendDoc(out, frameManifest, rawManifest); err != nil {
		return err
	}
	// The configuration is read against the size that the manifest
	// declares, never more than a frame can carry.
	manifest, err := img.Manifest()
	if err != nil {
		return fmt.Errorf("read the manifest: %w", err)
	}
	if manifest.Config.Size < 0 || manifest.Config.Size > maxDocFrame {
		return fmt.Errorf("the configuration is declared %d bytes long, more than the %d allowed", manifest.Config.Size, maxDocFrame)
	}
	tr.capBlobs(maxDocFrame)
	rawConfig, err := img.RawConfigFile()
	tr.capBlobs(0)
	if err != nil {
		return fmt.Errorf("read the configuration: %w", err)
	}
	if err := sendDoc(out, frameConfig, rawConfig); err != nil {
		return err
	}
	layers, err := img.Layers()
	if err != nil {
		return fmt.Errorf("list the layers: %w", err)
	}
	if req.MaxLayers > 0 && len(layers) > req.MaxLayers {
		return fmt.Errorf("the image has %d layers, more than the %d allowed", len(layers), req.MaxLayers)
	}

	// From here on the parent drives: it asks for the layers it does not
	// have, one at a time, and says when it is done.
	for {
		line, err := readLine(in, 64)
		if err != nil {
			return fmt.Errorf("read a command: %w", err)
		}
		verb, arg, _ := strings.Cut(string(line), " ")
		switch verb {
		case cmdEnd:
			return writeFrame(out, frameDone, nil)
		case cmdLayer:
			i, err := strconv.Atoi(arg)
			if err != nil || i < 0 || i >= len(layers) {
				return fmt.Errorf("asked for layer %q of %d", arg, len(layers))
			}
			if err := streamLayer(out, i, layers[i]); err != nil {
				return fmt.Errorf("layer %d: %w", i, err)
			}
		default:
			return fmt.Errorf("unknown command %q", clip(verb))
		}
	}
}

func sendDoc(out io.Writer, typ byte, doc []byte) error {
	if len(doc) > maxDocFrame {
		return fmt.Errorf("a document of %d bytes, more than the %d allowed", len(doc), maxDocFrame)
	}
	return writeFrame(out, typ, doc)
}

// streamLayer sends the uncompressed tar of a layer in frames. The
// registry client checks the compressed bytes against the digest of the
// manifest as it goes; the parent checks what comes out against the
// diff id.
func streamLayer(out io.Writer, i int, l v1.Layer) error {
	rc, err := l.Uncompressed()
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer rc.Close()
	if i < 0 || int64(i) > math.MaxUint32 {
		return fmt.Errorf("layer position %d does not fit a frame", i)
	}
	var pos [4]byte
	binary.BigEndian.PutUint32(pos[:], uint32(i))
	if err := writeFrame(out, frameLayerStart, pos[:]); err != nil {
		return err
	}
	buf := make([]byte, maxDataFrame)
	for {
		n, rerr := rc.Read(buf)
		if n > 0 {
			if err := writeFrame(out, frameLayerData, buf[:n]); err != nil {
				return err
			}
		}
		if rerr == io.EOF {
			return writeFrame(out, frameLayerEnd, nil)
		}
		if rerr != nil {
			return rerr
		}
	}
}

// maxAuxBody bounds every response body that is not a manifest, a
// configuration or a layer: the answers of a token endpoint, of a ping, and
// the error pages of a registry. They are small documents, and the client
// reads them whole.
const maxAuxBody = 1 << 20

// transport is the HTTP transport of the fetcher: no proxy from the
// environment, timeouts on the headers and on every body, a cap on every
// body that is read whole, and a refusal to speak to addresses of the
// machine's own networks other than the registry's.
type transport struct {
	base *http.Transport
	// plainHTTP lets a request go out without TLS, and to any address. It is
	// true in tests only.
	plainHTTP bool
	idle      time.Duration
	// registry is the host and port of the registry that was asked for:
	// the one address of an internal network that may be spoken to.
	registry string
	manCap   atomic.Int64
	blobCap  atomic.Int64
}

func newTransport(header, idle time.Duration, plainHTTP bool) *transport {
	t := &transport{idle: idle, plainHTTP: plainHTTP}
	d := net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	guarded := d
	guarded.Control = refuseInternal
	t.manCap.Store(maxDocFrame)
	t.blobCap.Store(maxDocFrame)
	t.base = &http.Transport{
		// Invariant: no proxy. The environment of the fetcher is empty,
		// and a transport that is not told otherwise would look there.
		Proxy: nil,
		// Invariant: the registry is the one host of the machine's own
		// networks that the fetcher speaks to. A redirect, or the realm of
		// a token service, that names another host is followed only if that
		// host answers from a public address: the address is checked where
		// the connection is made, so a name that resolves to an internal
		// address, or changes its answer, does not get through.
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if t.plainHTTP || strings.EqualFold(addr, t.registry) {
				return d.DialContext(ctx, network, addr)
			}
			return guarded.DialContext(ctx, network, addr)
		},
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: header,
		ExpectContinueTimeout: time.Second,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
	}
	return t
}

// setRegistry tells the transport which address is the registry's.
func (t *transport) setRegistry(hostPort string) { t.registry = hostPort }

// registryAddr is the host and port that the client connects to for a
// registry.
func registryAddr(r name.Registry) string {
	host := r.RegistryStr()
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	if r.Scheme() == "http" {
		return net.JoinHostPort(host, "80")
	}
	return net.JoinHostPort(host, "443")
}

// refuseInternal is the Control function of the dialer for every host but
// the registry: it sees the address that is about to be connected to, after
// the name was resolved, and refuses one that belongs to the machine or to
// a network around it.
func refuseInternal(network, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("refusing to connect to %q: not an address", address)
	}
	if isInternal(ip) {
		return fmt.Errorf("refusing to connect to %s: it is an address of this machine or of a private network, and only the registry's own host may be one; a redirect or a token service of a registry cannot send a pull there", ip)
	}
	return nil
}

// Prefixes of the address space that is not the public internet and that the
// standard library's predicates do not cover.
var internalPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),     // "this" network
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),  // IETF protocol assignments
	netip.MustParsePrefix("198.18.0.0/15"), // benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),   // reserved
	netip.MustParsePrefix("fec0::/10"),     // site-local, deprecated
	netip.MustParsePrefix("100::/64"),      // discard
	netip.MustParsePrefix("2001:db8::/32"), // documentation
	netip.MustParsePrefix("2001::/32"),     // Teredo
}

// isInternal reports whether ip is not an address of the public internet:
// loopback, private, link-local (the metadata service of a cloud among
// them), multicast, unspecified, and the ranges set aside for other uses. An
// IPv6 address that wraps an IPv4 one is judged by the IPv4 address.
func isInternal(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, p := range internalPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	if ip.Is6() {
		b := ip.As16()
		switch {
		case b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b: // 64:ff9b::/96
			return isInternal(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
		case b[0] == 0x20 && b[1] == 0x02: // 2002::/16
			return isInternal(netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}))
		}
	}
	return false
}

// capManifests bounds the body of every manifest request, in bytes; zero
// lifts the bound. capBlobs does the same for blobs: it is the size of a
// configuration until the fetcher starts to stream layers, and then zero,
// because a layer is passed on as it arrives and never read whole.
func (t *transport) capManifests(n int64) { t.manCap.Store(n) }
func (t *transport) capBlobs(n int64)     { t.blobCap.Store(n) }

// limitFor is the cap of the body that answers req.
//
// Invariant: no body is read without a cap unless it is a layer. A body is
// a manifest or a blob when the request, or the request it is a redirect
// from, is for a path of one: the registry sends a blob from another host
// by a redirect, to an address with no trace of the word "blobs" in it. Any
// other body, the answer of a token service, a ping or an error page, has
// the small cap of maxAuxBody, which the registry client reads whole and a
// hostile service could otherwise fill without end.
func (t *transport) limitFor(req *http.Request) int64 {
	manifest, blob := false, false
	for r := req; r != nil; {
		switch {
		case strings.Contains(r.URL.Path, "/manifests/"):
			manifest = true
		case strings.Contains(r.URL.Path, "/blobs/"):
			blob = true
		}
		if r.Response == nil {
			break
		}
		r = r.Response.Request
	}
	switch {
	case manifest:
		return t.manCap.Load()
	case blob:
		return t.blobCap.Load()
	}
	return maxAuxBody
}

// RoundTrip sends the request and wraps its body: a body that stays silent
// for the idle time is cut, and one that outgrows its cap is an error.
//
// Invariant: nothing is fetched without TLS unless the parent said that this
// is a test. The check is on every request and not only on the first: the
// client follows a redirect wherever it leads, and a registry (or whoever
// stands between) that answers an https request with a redirect to an http
// address of the host's network would otherwise make the fetcher a probe of
// it, and its answer the manifest of an image that is not pinned.
func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" && !t.plainHTTP {
		return nil, fmt.Errorf("refusing to fetch %s: only https is spoken to, and a registry that redirects elsewhere in clear text is not believed", req.URL.Redacted())
	}
	ctx, cancel := context.WithCancel(req.Context())
	resp, err := t.base.RoundTrip(req.WithContext(ctx))
	if err != nil {
		cancel()
		return nil, err
	}
	limit := t.limitFor(req)
	if limit > 0 && resp.ContentLength > limit {
		resp.Body.Close()
		cancel()
		return nil, fmt.Errorf("%s declares %d bytes, more than the %d allowed", req.URL.Path, resp.ContentLength, limit)
	}
	b := &body{rc: resp.Body, cancel: cancel, idle: t.idle, limit: limit, capped: limit > 0}
	b.timer = time.AfterFunc(t.idle, b.timeout)
	b.timer.Stop()
	resp.Body = b
	return resp, nil
}

// body is a response body with an idle timer and, for a capped one, a limit.
type body struct {
	rc       io.ReadCloser
	cancel   context.CancelFunc
	timer    *time.Timer
	idle     time.Duration
	limit    int64
	read     int64
	capped   bool
	timedOut atomic.Bool
}

func (b *body) timeout() {
	b.timedOut.Store(true)
	b.cancel()
}

func (b *body) Read(p []byte) (int, error) {
	if b.capped && int64(len(p)) > b.limit-b.read+1 {
		// One byte more than the limit is enough to tell that it was passed.
		p = p[:b.limit-b.read+1]
	}
	// The timer runs while the registry is waited for, and not while the
	// reader of the body is busy elsewhere: a parent that is slow to take
	// what the fetcher passes on must not make the registry look idle.
	b.timer.Reset(b.idle)
	n, err := b.rc.Read(p)
	b.timer.Stop()
	b.read += int64(n)
	if b.capped && b.read > b.limit {
		return n, fmt.Errorf("the body is longer than the %d bytes allowed", b.limit)
	}
	if err != nil && !errors.Is(err, io.EOF) && b.timedOut.Load() {
		err = fmt.Errorf("the registry sent nothing for %v: %w", b.idle, err)
	}
	return n, err
}

func (b *body) Close() error {
	b.timer.Stop()
	err := b.rc.Close()
	b.cancel()
	return err
}
