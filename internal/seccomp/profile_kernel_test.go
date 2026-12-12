//go:build linux && (amd64 || arm64) && !seccomp_stub

package seccomp

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/testhost"
)

func init() {
	helpers["profile"] = profileHelper
	helpers["threads"] = threadsHelper
	helpers["conflict"] = conflictHelper
}

// installNamed installs a profile on the helper, for good.
func installNamed(name string) error {
	r, err := Named(name)
	if err != nil {
		return err
	}
	p, err := r.Program()
	if err != nil {
		return err
	}
	return p.Install()
}

// kernelProbe is one system call made under an installed profile.
//
// A probe runs in a live Go process, so it must change nothing in it when
// the filter lets it through, and nothing that matters when the filter
// fails to stop it: the helper exits right after.
type kernelProbe struct {
	name string
	// call makes the system call and returns its errno, 0 for success.
	call func() syscall.Errno
	// want is the errno under both profiles, or under the default profile
	// when wantCompat is set. More than one value is given where the kernel
	// decides and kernels differ.
	want       []syscall.Errno
	wantCompat []syscall.Errno
	// without says what the kernel answers an unprivileged process when
	// there is no filter, where that is known and different: it is what
	// makes the probe proof that the filter acted. Empty when the answer is
	// the same either way, as for a call the filter is meant to let
	// through. The helper makes each call once before it installs the
	// filter. A probe with a "without" whose unfiltered answer is already
	// the wanted one proves nothing on this kernel: the test reports it as
	// inconclusive and does not count it as passed.
	without string
}

func raw(nr uintptr, a ...uintptr) syscall.Errno {
	var args [6]uintptr
	copy(args[:], a)
	_, _, e := unix.RawSyscall6(nr, args[0], args[1], args[2], args[3], args[4], args[5])
	return e
}

// closing makes a call that returns a descriptor and closes it.
func closing(nr uintptr, a ...uintptr) syscall.Errno {
	var args [6]uintptr
	copy(args[:], a)
	fd, _, e := unix.RawSyscall6(nr, args[0], args[1], args[2], args[3], args[4], args[5])
	if e == 0 {
		unix.Close(int(fd))
	}
	return e
}

func kernelProbes() []kernelProbe {
	const (
		high = uintptr(1) << 32          // a high half that is not zero
		ones = uintptr(0xffffffff) << 32 // a high half as sign extension leaves it

		keyctlGetKeyringID   = 0
		keySpecThreadKeyring = ^uintptr(0) // -1
		ptracePeekData       = 2
		addrNoRandomize      = 0x0040000
	)
	a, err := archFor(runtime.GOARCH)
	if err != nil {
		panic(err) // the file is built for the two architectures only
	}
	number := func(name string) uintptr {
		for _, s := range a.numbers {
			if s.name == name {
				return uintptr(s.nr)
			}
		}
		panic("no system call named " + name)
	}
	ok := []syscall.Errno{0}
	eperm := []syscall.Errno{unix.EPERM}
	enosys := []syscall.Errno{unix.ENOSYS}
	eafnosupport := []syscall.Errno{unix.EAFNOSUPPORT}

	// A descriptor that is not a terminal, for the ioctl probes.
	null, nullErr := unix.Open("/dev/null", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if nullErr != nil {
		null = -1
	}
	var limit, old unix.Rlimit
	var pair [2]int32
	var ptn uint32

	probes := []kernelProbe{
		// The four families are allowed, with or without a high half that
		// the kernel does not read.
		{name: "socket-unix", call: func() syscall.Errno {
			return closing(unix.SYS_SOCKET, unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC)
		}, want: ok},
		{name: "socket-inet", call: func() syscall.Errno {
			return closing(unix.SYS_SOCKET, unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC)
		}, want: ok},
		{name: "socket-netlink", call: func() syscall.Errno {
			return closing(unix.SYS_SOCKET, unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
		}, want: ok},
		{name: "socket-unix-high-half", call: func() syscall.Errno {
			return closing(unix.SYS_SOCKET, high|unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC)
		}, want: ok},

		// Every other family is refused. AF_INET6 is left out: a host
		// without IPv6 answers EAFNOSUPPORT itself.
		{name: "socket-vsock", call: func() syscall.Errno {
			return closing(unix.SYS_SOCKET, unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC)
		}, want: eafnosupport, without: "a socket, where the module is loaded"},
		{name: "socket-alg", call: func() syscall.Errno {
			return closing(unix.SYS_SOCKET, unix.AF_ALG, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC)
		}, want: eafnosupport, without: "a socket"},
		{name: "socket-packet", call: func() syscall.Errno { return closing(unix.SYS_SOCKET, unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC) }, want: eafnosupport, without: "EPERM"},
		{name: "socket-vsock-high-half", call: func() syscall.Errno {
			return closing(unix.SYS_SOCKET, ones|unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC)
		}, want: eafnosupport, without: "a socket, where the module is loaded"},
		{name: "socketpair-unix", call: func() syscall.Errno {
			e := raw(unix.SYS_SOCKETPAIR, unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0, uintptr(unsafe.Pointer(&pair)))
			if e == 0 {
				unix.Close(int(pair[0]))
				unix.Close(int(pair[1]))
			}
			return e
		}, want: ok},
		{name: "socketpair-inet", call: func() syscall.Errno {
			return raw(unix.SYS_SOCKETPAIR, unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0, uintptr(unsafe.Pointer(&pair)))
		}, want: eafnosupport, without: "EOPNOTSUPP"},

		// Namespaces.
		{name: "unshare", call: func() syscall.Errno { return raw(unix.SYS_UNSHARE, 0) }, want: eperm, without: "success: it asks for nothing"},
		{name: "clone3", call: func() syscall.Errno { return raw(unix.SYS_CLONE3, 0, 0) }, want: enosys, without: "EINVAL"},
		{name: "clone-newuser", call: func() syscall.Errno {
			return errnoOf(forkTrue(&syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER}))
		}, want: eperm, without: "a child in a new user namespace, or the refusal of the host's own policy"},
		{name: "fork", call: func() syscall.Errno { return errnoOf(forkTrue(&syscall.SysProcAttr{})) }, want: ok},

		// The limit on core files can be read and not set.
		{name: "prlimit-core-read", call: func() syscall.Errno {
			return raw(unix.SYS_PRLIMIT64, 0, unix.RLIMIT_CORE, 0, uintptr(unsafe.Pointer(&limit)))
		}, want: ok},
		{name: "prlimit-core-set", call: func() syscall.Errno {
			// The value just read: were the call let through, nothing
			// would change.
			return raw(unix.SYS_PRLIMIT64, 0, unix.RLIMIT_CORE, uintptr(unsafe.Pointer(&limit)), 0)
		}, want: eperm, without: "success"},
		{name: "setrlimit-core", call: func() syscall.Errno {
			return raw(unix.SYS_SETRLIMIT, unix.RLIMIT_CORE, uintptr(unsafe.Pointer(&limit)))
		}, want: eperm, without: "success"},
		{name: "prlimit-nofile-set", call: func() syscall.Errno {
			if e := raw(unix.SYS_PRLIMIT64, 0, unix.RLIMIT_NOFILE, 0, uintptr(unsafe.Pointer(&old))); e != 0 {
				return e
			}
			return raw(unix.SYS_PRLIMIT64, 0, unix.RLIMIT_NOFILE, uintptr(unsafe.Pointer(&old)), 0)
		}, want: ok},

		// Terminal injection is refused, also behind a high half. The
		// request that names a pseudo-terminal goes through to the kernel,
		// sign-extended as a C library passes it, and the kernel answers
		// that /dev/null is no terminal.
		{name: "ioctl-tiocsti", call: func() syscall.Errno {
			return raw(unix.SYS_IOCTL, uintptr(null), unix.TIOCSTI, uintptr(unsafe.Pointer(&ptn)))
		}, want: eperm, without: "ENOTTY"},
		{name: "ioctl-tiocsti-high-half", call: func() syscall.Errno {
			return raw(unix.SYS_IOCTL, uintptr(null), high|unix.TIOCSTI, uintptr(unsafe.Pointer(&ptn)))
		}, want: eperm, without: "ENOTTY"},
		{name: "ioctl-tioclinux", call: func() syscall.Errno {
			return raw(unix.SYS_IOCTL, uintptr(null), unix.TIOCLINUX, uintptr(unsafe.Pointer(&ptn)))
		}, want: eperm, without: "ENOTTY"},
		{name: "ioctl-tiocgptn-sign-extended", call: func() syscall.Errno {
			return raw(unix.SYS_IOCTL, uintptr(null), ones|unix.TIOCGPTN, uintptr(unsafe.Pointer(&ptn)))
		}, want: []syscall.Errno{unix.ENOTTY}},

		// personality: the query is allowed, a flag that weakens the
		// process is not.
		{name: "personality-query", call: func() syscall.Errno { return raw(unix.SYS_PERSONALITY, 0xffffffff) }, want: ok},
		{name: "personality-no-randomisation", call: func() syscall.Errno { return raw(unix.SYS_PERSONALITY, addrNoRandomize) }, want: eperm, without: "success"},

		// Calls refused by name in both profiles.
		{name: "keyctl", call: func() syscall.Errno { return raw(unix.SYS_KEYCTL, keyctlGetKeyringID, keySpecThreadKeyring, 0) }, want: eperm, without: "ENOKEY or success"},
		{name: "ptrace", call: func() syscall.Errno { return raw(unix.SYS_PTRACE, ptracePeekData, uintptr(os.Getpid()), 0, 0) }, want: eperm, without: "ESRCH"},
		{name: "io_uring_setup", call: func() syscall.Errno { return raw(unix.SYS_IO_URING_SETUP, 0, 0) }, want: eperm, without: "EFAULT or EINVAL, unless the host has switched io_uring off"},
		{name: "name_to_handle_at", call: func() syscall.Errno { return raw(unix.SYS_NAME_TO_HANDLE_AT, ^uintptr(0), 0, 0, 0, 0) }, want: eperm, without: "EFAULT"},
		{name: "open_tree_attr", call: func() syscall.Errno { return raw(number("open_tree_attr"), ^uintptr(0), 0, 0, 0, 0) }, want: eperm, without: "ENOSYS on a kernel older than the call, else another refusal"},
		{name: "lsm_set_self_attr", call: func() syscall.Errno { return raw(number("lsm_set_self_attr"), 0, 0, 0, 0) }, want: eperm, without: "ENOSYS on a kernel older than the call, else another refusal"},

		// Calls nobody chose to allow: not implemented in the default
		// profile, the kernel's own answer in compat.
		{name: "sethostname", call: func() syscall.Errno { return raw(unix.SYS_SETHOSTNAME, 0, 0) }, want: enosys, wantCompat: eperm, without: "EPERM"},
		{name: "get_mempolicy", call: func() syscall.Errno { return raw(unix.SYS_GET_MEMPOLICY, 0, 0, 0, 0, 0) }, want: enosys, wantCompat: []syscall.Errno{0, unix.ENOSYS}, without: "success, or ENOSYS on a kernel built without NUMA"},
	}
	if runtime.GOARCH == "amd64" {
		// A number with the x32 bit set, through the native instruction:
		// not implemented. A kernel built with the x32 interface runs
		// getpid for it; one built without answers ENOSYS itself, and the
		// probe is then inconclusive. A number above the table needs no
		// probe here: the kernel answers ENOSYS for it unfiltered, and the
		// emulator covers what the filter does with it.
		probes = append(probes, kernelProbe{name: "x32-number", call: func() syscall.Errno {
			return raw(x32Base | unix.SYS_GETPID)
		}, want: enosys, without: "success on a kernel with the x32 interface, ENOSYS on one without it"})
	}
	return probes
}

// profileHelper makes every probe once without a filter, installs the
// profile named by its argument and makes them again. It prints one line
// per probe and round: "before <name> errno=<number>" and "probe <name>
// errno=<number>".
func profileHelper(profile string) int {
	// Every probe runs on this thread, so that the last check compares it
	// with another one.
	runtime.LockOSThread()
	probes := kernelProbes()
	// The unfiltered answers say whether a probe can show that the filter
	// acted: a kernel without the module, or a host policy that already
	// refuses the call, gives the answer the filter is expected to give.
	for _, p := range probes {
		fmt.Printf("before %s errno=%d\n", p.name, p.call())
	}
	if err := installNamed(profile); err != nil {
		fmt.Println("FAIL install:", err)
		return 2
	}
	for _, p := range probes {
		fmt.Printf("probe %s errno=%d\n", p.name, p.call())
	}
	if err := descriptorTableShared(); err != nil {
		fmt.Println("FAIL shared-files:", err)
		return 2
	}
	fmt.Println("ok shared-files")
	return 0
}

// TestProfilesInRealKernel installs each profile in a helper process and
// makes real system calls under it. The emulator tests say what the
// programs answer; this says the kernel takes the programs and gives those
// answers to a caller.
func TestProfilesInRealKernel(t *testing.T) {
	if _, err := os.Stat("/bin/true"); err != nil {
		// The fork and clone probes start it.
		if corpusRequired() {
			t.Fatalf("/bin/true is not available, and %s says the corpus must run here: this is a failure, not a skip", testhost.EnvRequire)
		}
		t.Skip("/bin/true is not available")
	}
	for _, profile := range []string{profileDefault, profileCompat} {
		t.Run(profile, func(t *testing.T) {
			stdout, stderr, err := startHelper(t, "profile:"+profile, time.Minute, nil)
			if err != nil {
				t.Fatalf("the helper failed: %v\n%s", err, helperOutput(stdout, stderr))
			}
			got, before := map[string]syscall.Errno{}, map[string]syscall.Errno{}
			sharedFiles := false
			for _, line := range strings.Split(stdout, "\n") {
				f := strings.Fields(line)
				switch {
				case len(f) == 3 && (f[0] == "probe" || f[0] == "before"):
					n, err := strconv.Atoi(strings.TrimPrefix(f[2], "errno="))
					if err != nil {
						t.Fatalf("line %q: %v", line, err)
					}
					if f[0] == "probe" {
						got[f[1]] = syscall.Errno(n)
					} else {
						before[f[1]] = syscall.Errno(n)
					}
				case line == "ok shared-files":
					sharedFiles = true
				}
			}
			for _, p := range kernelProbes() {
				want, passThrough := p.want, false
				if profile == profileCompat && p.wantCompat != nil {
					// Compat lets this call through: the answer is the
					// kernel's, and the probe says nothing about the
					// filter acting.
					want, passThrough = p.wantCompat, true
				}
				t.Run(p.name, func(t *testing.T) {
					e, reported := got[p.name]
					if !reported {
						t.Fatal("the helper did not report it")
					}
					b, ran := before[p.name]
					if !ran {
						t.Fatal("the helper did not report the answer without a filter")
					}
					if !errnoIn(e, want) {
						t.Fatalf("errno %d (%s) with the filter, want %s (without it: %s; expected without: %s)", int(e), errnoName(e), errnoNames(want), errnoName(b), p.without)
					}
					// The answer is right. It proves the filter acted only
					// if the kernel would have answered differently.
					if p.without != "" && !passThrough && errnoIn(b, want) {
						msg := fmt.Sprintf("the kernel answers %s without a filter, which is what the filter is expected to give: this host cannot show that the filter acted", errnoName(b))
						if testhost.Required(testhost.Probes) {
							t.Fatalf("%s (%s lists probes: this is a failure, not a skip)", msg, testhost.EnvRequire)
						}
						t.Skipf("inconclusive: %s (set %s=probes to make this a failure)", msg, testhost.EnvRequire)
					}
				})
			}
			if !sharedFiles {
				t.Error("the helper did not confirm that its probes left the descriptor table shared")
			}
			if t.Failed() {
				t.Log(helperOutput(stdout, stderr))
			}
		})
	}
}

func errnoIn(e syscall.Errno, set []syscall.Errno) bool {
	for _, s := range set {
		if e == s {
			return true
		}
	}
	return false
}

func errnoName(e syscall.Errno) string {
	if e == 0 {
		return "success"
	}
	if name := unix.ErrnoName(e); name != "" {
		return name
	}
	return "errno " + strconv.Itoa(int(e))
}

func errnoNames(es []syscall.Errno) string {
	names := make([]string, len(es))
	for i, e := range es {
		names[i] = errnoName(e)
	}
	return strings.Join(names, " or ")
}

// taskStates reads the Seccomp and NoNewPrivs lines of every thread of this
// process: "<tid> seccomp=<mode> nnp=<0|1>", in thread order.
func taskStates() ([]string, error) {
	tasks, err := os.ReadDir("/proc/self/task")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, task := range tasks {
		status, err := os.ReadFile(filepath.Join("/proc/self/task", task.Name(), "status"))
		if err != nil {
			if os.IsNotExist(err) {
				continue // the thread ended between the listing and the read
			}
			return nil, err
		}
		seccompMode, nnp := "?", "?"
		for _, line := range strings.Split(string(status), "\n") {
			if v, ok := strings.CutPrefix(line, "Seccomp:"); ok {
				seccompMode = strings.TrimSpace(v)
			}
			if v, ok := strings.CutPrefix(line, "NoNewPrivs:"); ok {
				nnp = strings.TrimSpace(v)
			}
		}
		out = append(out, fmt.Sprintf("%s seccomp=%s nnp=%s", task.Name(), seccompMode, nnp))
	}
	sort.Strings(out)
	return out, nil
}

// holdThreads starts n goroutines, each locked to a thread of its own, and
// returns when all of them hold their thread. They hold it until the
// process exits.
func holdThreads(n int) {
	ready := make(chan struct{})
	for i := 0; i < n; i++ {
		go func() {
			runtime.LockOSThread()
			ready <- struct{}{}
			select {}
		}()
	}
	for i := 0; i < n; i++ {
		<-ready
	}
}

// threadsBefore is the number of threads the helper holds before it installs
// the filter, beside those the runtime has anyway; threadsAfter is the
// number it holds in addition afterwards.
const (
	threadsBefore = 10
	threadsAfter  = 3
)

// threadsHelper installs the default profile in a process that already has
// many threads and prints the state of each: "task <tid> seccomp=2 nnp=1".
func threadsHelper(string) int {
	holdThreads(threadsBefore)
	before, err := taskStates()
	if err != nil {
		fmt.Println("FAIL read the threads:", err)
		return 2
	}
	fmt.Printf("before %d\n", len(before))
	if err := installNamed(profileDefault); err != nil {
		fmt.Println("FAIL install:", err)
		return 2
	}
	// Threads made after the filter inherit it; make a few to see.
	holdThreads(threadsAfter)
	after, err := taskStates()
	if err != nil {
		fmt.Println("FAIL read the threads:", err)
		return 2
	}
	for _, line := range after {
		fmt.Println("task", line)
	}
	return 0
}

// TestInstallCoversEveryThread: Install is made from one thread of a Go
// process that has many, and no thread may be left without the filter or
// without no_new_privs.
func TestInstallCoversEveryThread(t *testing.T) {
	stdout, stderr, err := startHelper(t, "threads", time.Minute, nil)
	if err != nil {
		t.Fatalf("the helper failed: %v\n%s", err, helperOutput(stdout, stderr))
	}
	before, tasks := 0, 0
	for _, line := range strings.Split(stdout, "\n") {
		f := strings.Fields(line)
		switch {
		case len(f) == 2 && f[0] == "before":
			before, _ = strconv.Atoi(f[1])
		case len(f) == 4 && f[0] == "task":
			tasks++
			if f[2] != "seccomp=2" || f[3] != "nnp=1" {
				t.Errorf("thread %s has %s and %s after Install, want seccomp=2 (filter) and nnp=1", f[1], f[2], f[3])
			}
		}
	}
	if before <= threadsBefore {
		t.Errorf("the helper had %d threads when it installed the filter, want more than %d: the test did not exercise a process with many threads", before, threadsBefore)
	}
	// The goroutines that hold a thread each, ten from before the filter and
	// three from after, and the thread that listed them. The runtime may
	// have given an idle thread to one of the three, so the count need not
	// have grown by three.
	if least := threadsBefore + threadsAfter + 1; tasks < least {
		t.Errorf("%d threads listed after Install, want at least %d", tasks, least)
	}
	if t.Failed() {
		t.Log(helperOutput(stdout, stderr))
	}
}

// conflictHelper gives one thread a filter of its own, then asks for the
// default profile on every thread. The kernel can only do that when no
// thread has a filter the installing thread lacks, so Install must fail,
// say which thread stood in the way, and leave the installing thread
// without a filter: all threads or none.
func conflictHelper(string) int {
	allowAll := []unix.SockFilter{{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW}}
	alone := make(chan error)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread keeps its filter and is not reused
		if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
			alone <- err
			return
		}
		fprog := unix.SockFprog{Len: uint16(len(allowAll)), Filter: &allowAll[0]}
		if _, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, 0, uintptr(unsafe.Pointer(&fprog))); e != 0 {
			alone <- e
			return
		}
		alone <- nil
		select {}
	}()
	if err := <-alone; err != nil {
		fmt.Println("FAIL filter on one thread:", err)
		return 2
	}

	runtime.LockOSThread()
	err := installNamed(profileDefault)
	if err == nil {
		fmt.Println("FAIL install: no error with a thread that has its own filter")
		return 2
	}
	fmt.Println("error", err)
	states, readErr := taskStates()
	if readErr != nil {
		fmt.Println("FAIL read the threads:", readErr)
		return 2
	}
	self := strconv.Itoa(unix.Gettid())
	for _, line := range states {
		if strings.HasPrefix(line, self+" ") {
			fmt.Println("installer", line)
		}
	}
	return 0
}

func TestInstallIsAllThreadsOrNone(t *testing.T) {
	stdout, stderr, err := startHelper(t, "conflict", time.Minute, nil)
	if err != nil {
		t.Fatalf("the helper failed: %v\n%s", err, helperOutput(stdout, stderr))
	}
	var sawError, sawInstaller bool
	for _, line := range strings.Split(stdout, "\n") {
		if msg, ok := strings.CutPrefix(line, "error "); ok {
			sawError = true
			if !strings.Contains(msg, "thread ") || !strings.Contains(msg, "installed nothing") {
				t.Errorf("the error does not name the thread and say that nothing was installed: %s", msg)
			}
		}
		if f := strings.Fields(line); len(f) == 4 && f[0] == "installer" {
			sawInstaller = true
			if f[2] != "seccomp=0" {
				t.Errorf("the installing thread has %s after a failed Install, want seccomp=0: a filter on some threads only is what Install exists to prevent", f[2])
			}
		}
	}
	if !sawError || !sawInstaller {
		t.Errorf("the helper did not report the error and the state of the installing thread\n%s", helperOutput(stdout, stderr))
	}
}
