package egress

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/exit"
	"github.com/camilbenameur/sandmeter/internal/hidden/entry"
	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/policy"
)

// The descriptors of the proxy process. Its parent prepares exactly these,
// besides the three standard streams.
const (
	// ControlFD carries the handshake and then the configuration, one
	// message. After that its end of file is the order to stop: the parent
	// closes it, or dies, and the proxy ends.
	ControlFD = entry.ControlFD
	// ListenerFD is the listening socket, created inside the sandbox's
	// network namespace and bound to ListenAddr.
	ListenerFD = 4
	// FlowFD is the stream on which the proxy writes its account, for
	// ReadFlows at the other end. A pipe or a socket.
	FlowFD = 5
)

// MaxConfigBytes bounds the configuration message.
const MaxConfigBytes = 256 << 10

// maxFilterInsns is the kernel's bound on a filter program.
const maxFilterInsns = 4096

// stopGrace is how long the proxy takes, at most, to end after the order
// to stop: its connections are closed at once, and what is left is the
// writing of the account, which waits on its reader.
const stopGrace = 2 * time.Second

// Config is the configuration message of the proxy process: what its
// parent decides for it. It is written by WriteConfig and read by Main,
// both from one build; the encoding is not a stable format.
type Config struct {
	// Allow is the allow list of the sandbox's policy.
	Allow []policy.Dest `json:"allow"`
	// DenyExtra is the operator's list of forbidden address prefixes, IPv4
	// (a mapped one is converted, another IPv6 prefix is refused).
	DenyExtra []netip.Prefix `json:"deny_extra"`
	// Limits bounds the proxy. Zero fields take the defaults.
	Limits Limits `json:"limits"`
	// Filter is the syscall filter the proxy installs on itself before it
	// serves, as EncodeFilter returns it. It is required: the proxy does
	// not serve without a filter.
	Filter []byte `json:"filter"`
}

// EncodeFilter returns a classic BPF program in the form Config carries
// it: eight bytes per instruction, the code as a little-endian 16-bit
// value, the two jump offsets, and the operand as a little-endian 32-bit
// value.
//
// The program travels in the message because the parent chooses it, with
// the profiles of the seccomp package, and this package must not depend on
// that one to be confined by it.
func EncodeFilter(prog []unix.SockFilter) []byte {
	out := make([]byte, 0, 8*len(prog))
	for _, ins := range prog {
		out = binary.LittleEndian.AppendUint16(out, ins.Code)
		out = append(out, ins.Jt, ins.Jf)
		out = binary.LittleEndian.AppendUint32(out, ins.K)
	}
	return out
}

func decodeFilter(b []byte) ([]unix.SockFilter, error) {
	if len(b) == 0 {
		return nil, errors.New("the configuration holds no syscall filter, and the proxy does not serve without one")
	}
	if len(b)%8 != 0 || len(b)/8 > maxFilterInsns {
		return nil, fmt.Errorf("the syscall filter is %d bytes, which is not 1 to %d instructions of 8 bytes", len(b), maxFilterInsns)
	}
	prog := make([]unix.SockFilter, len(b)/8)
	for i := range prog {
		ins := b[8*i:]
		prog[i] = unix.SockFilter{
			Code: binary.LittleEndian.Uint16(ins),
			Jt:   ins[2],
			Jf:   ins[3],
			K:    binary.LittleEndian.Uint32(ins[4:]),
		}
	}
	return prog, nil
}

// WriteConfig is the parent's side of the configuration: it writes c on
// the control channel of a proxy process, after the handshake
// (entry.Offer). The message is one line of JSON.
func WriteConfig(w io.Writer, c Config) error {
	line, err := json.Marshal(c)
	if err != nil {
		return fmt.Errorf("egress: encode the configuration: %w", err)
	}
	if len(line)+1 > MaxConfigBytes {
		return fmt.Errorf("egress: the configuration is %d bytes, more than the %d a proxy reads", len(line)+1, MaxConfigBytes)
	}
	if _, err := w.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("egress: write the configuration: %w", err)
	}
	return nil
}

// parseConfig decodes one configuration message, without its newline, and
// checks it. Unknown fields are errors: the two ends are one build, and a
// field the proxy does not know is a setting it would not apply.
func parseConfig(line []byte) (Config, []unix.SockFilter, error) {
	var c Config
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, nil, fmt.Errorf("the configuration is not valid: %w", err)
	}
	if dec.More() {
		return c, nil, errors.New("the configuration is followed by something else")
	}
	for i, d := range c.Allow {
		if d.Host == "" || d.Port == 0 {
			return c, nil, fmt.Errorf("allowed destination %d is not a destination", i)
		}
	}
	for i, p := range c.DenyExtra {
		q, err := denyPrefix(i, p)
		if err != nil {
			return c, nil, err
		}
		c.DenyExtra[i] = q
	}
	lim, err := c.Limits.withDefaults()
	if err == nil {
		err = lim.validate()
	}
	if err != nil {
		return c, nil, fmt.Errorf("the limits are not valid: %w", err)
	}
	c.Limits = lim
	prog, err := decodeFilter(c.Filter)
	if err != nil {
		return c, nil, err
	}
	return c, prog, nil
}

// readConfig reads the configuration message from the control channel:
// one line, at most MaxConfigBytes, within timeout. The parent sends
// nothing after it.
func readConfig(fd int, timeout time.Duration) ([]byte, error) {
	deadline := time.Now().Add(timeout)
	var line []byte
	chunk := make([]byte, 4096)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return nil, fmt.Errorf("no configuration within %v", timeout)
		}
		n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, int(left.Milliseconds())+1)
		if err == unix.EINTR || (err == nil && n == 0) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("waiting for the configuration: %w", err)
		}
		m, err := unix.Read(fd, chunk)
		if err == unix.EINTR || err == unix.EAGAIN {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("reading the configuration: %w", err)
		}
		if m == 0 {
			return nil, errors.New("the control channel closed before the configuration")
		}
		line = append(line, chunk[:m]...)
		if i := bytes.IndexByte(line, '\n'); i >= 0 {
			if i != len(line)-1 {
				return nil, errors.New("the configuration is followed by something else")
			}
			return line[:i], nil
		}
		if len(line) >= MaxConfigBytes {
			return nil, fmt.Errorf("the configuration is longer than %d bytes", MaxConfigBytes)
		}
	}
}

// Main is the hidden entry point entry.Egress: the proxy process of one
// command. Its parent hands it three descriptors (ControlFD, ListenerFD,
// FlowFD) and, on the first, the handshake and one configuration message;
// it has no other input, and it takes nothing from its command line or its
// environment but the log level.
//
// In this order it: completes the handshake; refuses to go on with any
// privilege; reads its configuration; checks that the listener is the one
// it expects; confines itself (see confine); and only then serves, until
// its control channel reaches end of file. It writes its account on FlowFD
// and ends it with the closing line, so that an account without one means
// the process did not end this way.
//
// It never returns. Every refusal is one line on standard error and
// exit.Failure, before a single connection is accepted.
func Main() {
	control := entry.MustAccept(ControlFD, entry.Egress)
	os.Exit(run(control))
}

func run(control *os.File) int {
	refuse := func(err error) int {
		fmt.Fprintf(os.Stderr, "sandmeter: %s: %v\n", entry.Egress, err)
		return exit.Failure
	}

	// Invariant: the process that parses what a sandbox sends holds no
	// privilege: not root under any of its user ids, and no capability. It
	// does not drop what it was wrongly given and go on; it stops. There
	// is no other identity to fall back to: whoever starts the proxy gives
	// it an id of its own.
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return refuse(fmt.Errorf("cannot read its own capabilities: %w", err))
	}
	ruid, euid, suid := unix.Getresuid()
	if err := checkUnprivileged([3]int{ruid, euid, suid}, string(status)); err != nil {
		return refuse(err)
	}

	if err := checkDescriptors("/proc/self/fd", "/proc/self/fdinfo"); err != nil {
		return refuse(err)
	}

	line, err := readConfig(int(control.Fd()), entry.Timeout)
	if err != nil {
		return refuse(err)
	}
	cfg, filter, err := parseConfig(line)
	if err != nil {
		return refuse(err)
	}

	if err := checkListener(ListenerFD); err != nil {
		return refuse(err)
	}
	unix.CloseOnExec(ListenerFD)
	lf := os.NewFile(ListenerFD, "listener")
	ln, err := net.FileListener(lf)
	lf.Close()
	if err != nil {
		return refuse(fmt.Errorf("cannot use the listener on descriptor %d: %w", ListenerFD, err))
	}
	defer ln.Close()
	if err := entry.CheckChannel(FlowFD); err != nil {
		return refuse(fmt.Errorf("the stream of the account: %w", err))
	}
	unix.CloseOnExec(FlowFD)
	flows := os.NewFile(FlowFD, "flows")
	defer flows.Close()

	if err := confine(filter); err != nil {
		return refuse(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopping := make(chan struct{})
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		// End of file is the order to stop. So is anything else: the
		// parent sends nothing after the configuration.
		var b [1]byte
		_, _ = control.Read(b[:])
		close(stopping)
		cancel()
		// What remains is to close the connections and finish the
		// account. A reader that no longer reads must not keep the
		// process alive.
		select {
		case <-finished:
		case <-time.After(stopGrace):
			fmt.Fprintf(os.Stderr, "sandmeter: %s: could not finish its account within %v of the order to stop\n", entry.Egress, stopGrace)
			os.Exit(exit.Failure)
		}
	}()

	account := NewFlowWriter(flows)
	// Invariant: the proxy serves only while it can record. When the
	// stream of the account refuses a write, the service ends.
	account.OnError(func(error) { cancel() })
	server := &Server{
		Allow:     cfg.Allow,
		DenyExtra: cfg.DenyExtra,
		Limits:    cfg.Limits,
		Sink:      account,
		Log:       logger(os.Getenv(layout.EnvLog)),
	}
	serveErr := server.Serve(ctx, ln)
	closeErr := account.Close()
	if serveErr != nil {
		return refuse(serveErr)
	}
	if closeErr != nil {
		return refuse(closeErr)
	}
	select {
	case <-stopping:
		return exit.OK
	default:
		// The service ended and nobody asked it to.
		return refuse(errors.New("the service ended without the order to stop"))
	}
}

// logger returns the logger of the process: standard error, at the level
// the environment names, warnings and errors by default.
func logger(level string) *slog.Logger {
	lv := slog.LevelWarn
	switch level {
	case "debug":
		lv = slog.LevelDebug
	case "info":
		lv = slog.LevelInfo
	case "error":
		lv = slog.LevelError
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lv}))
}

// checkUnprivileged reports whether a process with these real, effective
// and saved user ids, and this /proc/self/status, holds no privilege: no
// user id 0, no group id 0 (the group of root owns files that an id of its
// own does not), and no capability.
func checkUnprivileged(uids [3]int, status string) error {
	for _, uid := range uids {
		if uid == 0 {
			return fmt.Errorf("refuses to run as root (real, effective and saved user ids %d, %d, %d): it reads what a sandbox sends, and is started under an id of its own, without privilege", uids[0], uids[1], uids[2])
		}
	}
	// Invariant: no group of the process is the group of root. A supervisor
	// that starts the proxy under a new user id and keeps its own groups
	// would hand it the files of those groups.
	gids, ok := statusField(status, "Gid")
	if !ok {
		return errors.New("cannot tell its groups: /proc/self/status has no Gid line")
	}
	groups, ok := statusField(status, "Groups")
	if !ok {
		return errors.New("cannot tell its groups: /proc/self/status has no Groups line")
	}
	for _, g := range append(strings.Fields(gids), strings.Fields(groups)...) {
		if n, err := strconv.Atoi(g); err != nil || n == 0 {
			return fmt.Errorf("refuses to run in the group of root or in a group it cannot read (Gid %q, Groups %q): it is started under a group id of its own and in no other", gids, groups)
		}
	}
	for _, set := range []string{"CapEff", "CapPrm"} {
		value, ok := statusField(status, set)
		if !ok {
			return fmt.Errorf("cannot tell its capabilities: /proc/self/status has no %s line", set)
		}
		if strings.Trim(value, "0") != "" || value == "" {
			return fmt.Errorf("refuses to run with capabilities (%s is %s): it reads what a sandbox sends, and is started without any", set, value)
		}
	}
	return nil
}

// statusField returns the value of one line of a /proc/<pid>/status file.
func statusField(status, name string) (string, bool) {
	for _, line := range strings.Split(status, "\n") {
		if key, value, ok := strings.Cut(line, ":"); ok && key == name {
			return strings.TrimSpace(value), true
		}
	}
	return "", false
}

// checkDescriptors reports whether the process holds no open descriptor
// beyond the standard streams, ControlFD, ListenerFD and FlowFD, and those
// of the Go runtime itself. dir is the directory of descriptors of the
// process.
//
// Invariant: the process that parses what a sandbox sends holds nothing
// its parent did not mean it to. A directory descriptor left open, or the
// supervisor's end of a socket, would stay reachable from the process the
// sandbox talks to. The refusal names the descriptor and what it is.
//
// The runtime's own descriptors are recognised by exactly what they are,
// and nothing wider: its event poller and wake-up are the anonymous inodes
// named eventpoll and eventfd (not any other anonymous inode: a pidfd, a
// userfaultfd, an io_uring, a bpf or a perf descriptor would be a
// capability the parent leaked), and the file with the processor quota of
// the control group, which it reads at start-up, is a cpu.max under
// /sys/fs/cgroup opened read-only. infoDir is the directory of descriptor
// information that goes with dir, where the open flags are read.
func checkDescriptors(dir, infoDir string) error {
	names, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("cannot list its descriptors: %w", err)
	}
	for _, n := range names {
		fd, err := strconv.Atoi(n.Name())
		if err != nil || fd <= FlowFD {
			continue
		}
		target, err := os.Readlink(filepath.Join(dir, n.Name()))
		if err != nil {
			// The descriptor of the listing itself, closed by now.
			continue
		}
		if runtimeDescriptor(target, filepath.Join(infoDir, n.Name())) {
			continue
		}
		return fmt.Errorf("descriptor %d is open (%s), and its parent gives it only the standard streams and descriptors %d, %d and %d: close it before starting the proxy", fd, target, ControlFD, ListenerFD, FlowFD)
	}
	return nil
}

// runtimeDescriptor reports whether a descriptor that links to target, and
// whose information is in the file info, is one the Go runtime opens for
// itself.
func runtimeDescriptor(target, info string) bool {
	switch target {
	case "anon_inode:[eventpoll]", "anon_inode:[eventfd]":
		return true
	}
	if !strings.HasPrefix(target, cgroupRoot) || filepath.Base(target) != "cpu.max" {
		return false
	}
	return readOnlyDescriptor(info)
}

// cgroupRoot is where the control groups are mounted, and where the runtime
// reads its processor quota.
const cgroupRoot = "/sys/fs/cgroup/"

// readOnlyDescriptor reports whether the descriptor whose information is in
// the file info was opened for reading only. A descriptor whose flags
// cannot be read is not.
func readOnlyDescriptor(info string) bool {
	b, err := os.ReadFile(info)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		v, ok := strings.CutPrefix(line, "flags:")
		if !ok {
			continue
		}
		flags, err := strconv.ParseUint(strings.TrimSpace(v), 8, 32)
		return err == nil && flags&unix.O_ACCMODE == unix.O_RDONLY
	}
	return false
}

// checkListener reports whether descriptor fd is the listener the proxy
// expects: a listening stream socket of the IPv4 family bound to
// ListenAddr.
//
// Invariant: the listener is a listening IPv4 stream socket bound to
// 127.0.0.1:3128 and alone on that address (no SO_REUSEPORT). A listener
// bound to another address, such as one of the host, would make it an open
// proxy for whoever can reach that address; the descriptor is checked, not
// trusted.
//
// What the check cannot tell is the network namespace of the socket: a
// listener on 127.0.0.1:3128 in the namespace of the sandbox and one on
// the host's loopback look the same from here, and asking for the
// namespace needs a capability the process has not got. That the socket
// belongs to the sandbox's namespace is the starter's to guarantee, and the
// integration test of the starter checks it from the host: the address must
// refuse connections for as long as the session runs.
func checkListener(fd int) error {
	want := netip.MustParseAddrPort(ListenAddr)
	bad := func(format string, args ...any) error {
		return fmt.Errorf("descriptor %d is not the listener of the proxy: %s", fd, fmt.Sprintf(format, args...))
	}
	for _, opt := range []struct {
		opt  int
		want int
		what string
	}{
		{unix.SO_DOMAIN, unix.AF_INET, "an IPv4 socket"},
		{unix.SO_TYPE, unix.SOCK_STREAM, "a stream socket"},
		{unix.SO_ACCEPTCONN, 1, "listening"},
	} {
		got, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, opt.opt)
		if err != nil {
			return bad("%v", err)
		}
		if got != opt.want {
			return bad("it is not %s", opt.what)
		}
	}
	// Invariant: the listener is the only one on its address. With
	// SO_REUSEPORT another socket, of another process, could be bound to
	// the same address and be given part of the connections.
	if reuse, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEPORT); err != nil {
		return bad("%v", err)
	} else if reuse != 0 {
		return bad("SO_REUSEPORT is set, so that another socket could share its address")
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		return bad("%v", err)
	}
	in4, ok := sa.(*unix.SockaddrInet4)
	if !ok {
		return bad("it has no IPv4 address")
	}
	if got := netip.AddrPortFrom(netip.AddrFrom4(in4.Addr), uint16(in4.Port)); got != want {
		return bad("it is bound to %s, not to %s", got, want)
	}
	return nil
}

// confine takes from the process what it does not need before it reads a
// byte from a sandbox: core dumps, most of its descriptor allowance, the
// right to gain privilege through an executable, and every system call the
// filter of its parent does not allow.
//
// Invariant: the proxy serves only under a syscall filter, on every one of
// its threads. No program, an empty one or one the kernel refuses ends the
// process.
func confine(filter []unix.SockFilter) error {
	return confineWith(filter, nil)
}

// confineWith is confine, with a function that tests give to be called
// between the two steps that must run on one thread: setting no_new_privs
// and installing the filter.
func confineWith(filter []unix.SockFilter, between func()) error {
	// no_new_privs belongs to one thread, and the install of the filter on
	// all threads (TSYNC) copies it from the thread that makes the call,
	// refusing an unprivileged caller whose thread does not have it. The
	// two calls therefore have to be made by the same thread, which the Go
	// scheduler does not promise for two calls in a row.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if len(filter) == 0 || len(filter) > maxFilterInsns {
		return fmt.Errorf("the syscall filter has %d instructions, and the proxy does not serve without a filter of 1 to %d", len(filter), maxFilterInsns)
	}
	// A crash must not hand the memory of the process to a core handler,
	// which the kernel starts as root. Not being dumpable is what
	// prevents the dump. The limit of 1 is a second line: it is the one
	// value at which the kernel does not start a piped handler, which it
	// does at 0. It can only be set where the limit inherited allows it.
	var core unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &core); err != nil {
		return fmt.Errorf("read the core limit: %w", err)
	}
	if core.Max > 1 {
		core.Max = 1
	}
	core.Cur = core.Max
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &core); err != nil {
		return fmt.Errorf("set the core limit: %w", err)
	}
	var files unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &files); err != nil {
		return fmt.Errorf("read the descriptor limit: %w", err)
	}
	if files.Max > nofileLimit {
		files.Max = nofileLimit
	}
	files.Cur = files.Max
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &files); err != nil {
		return fmt.Errorf("set the descriptor limit: %w", err)
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("make the process non-dumpable: %w", err)
	}
	if dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0); err != nil || dumpable != 0 {
		return fmt.Errorf("the process is still dumpable (%d, %v)", dumpable, err)
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("set no_new_privs: %w", err)
	}
	if between != nil {
		between()
	}
	// The install is written out here, and not taken from the seccomp
	// package, so that the proxy depends on nothing of the package whose
	// profile confines it. SECCOMP_FILTER_FLAG_TSYNC puts the filter, and
	// no_new_privs with it, on every thread of the process: the Go
	// runtime has started several by now, and a goroutine runs on any of
	// them. With that flag the call returns the id of a thread it could
	// not reach, instead of installing anything.
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	tid, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog)))
	runtime.KeepAlive(filter)
	if errno != 0 {
		return fmt.Errorf("install the syscall filter: %w", errno)
	}
	if tid != 0 {
		return fmt.Errorf("install the syscall filter: thread %d could not be put under it", tid)
	}
	return nil
}
