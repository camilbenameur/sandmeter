//go:build integration && linux

package native_test

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The helper is the test binary, run inside a sandbox as /helper. Each mode
// reports one thing on standard output and ends.

// report is what the "report" mode finds out about its own process.
type report struct {
	Pid, Ppid, Uid, Gid int
	// Status holds the fields of /proc/self/status the tests look at.
	Status   map[string]string
	Cgroup   string
	Hostname string
	Nofile   [2]uint64
	Core     [2]uint64
	// Fds maps each open descriptor to its target.
	Fds        map[string]string
	Env        []string
	Keyring    int
	KeyringErr string
	Cwd        string
	Mounts     string
	Ifaces     []string
	Hostname2  string
	// Limits is /proc/self/limits, OOMScoreAdj /proc/self/oom_score_adj, Nice
	// the nice value and Sched the scheduling policy.
	Limits, OOMScoreAdj string
	Nice, Sched         int
}

// noValue marks a number of the report that was not read.
const noValue = -1000

// oomHold keeps what the oom mode allocates reachable.
var oomHold [][]byte

func runHelper(mode string) int {
	args := os.Args[2:]
	switch mode {
	case "report":
		return doReport()
	case "exit":
		n, _ := strconv.Atoi(args[0])
		return n
	case "sleep":
		time.Sleep(time.Hour)
		return 0
	case "ready-sleep":
		// Says that it is in its final state, then waits to be ended: a test
		// that wants to stop it, cancel it or wait for its clock waits for
		// this line.
		fmt.Println("ready")
		time.Sleep(time.Hour)
		return 0
	case "ready-ignore-term":
		// The same, and SIGTERM does not end it: only the kill after the
		// grace does.
		signal.Ignore(syscall.SIGTERM)
		fmt.Println("ready")
		time.Sleep(time.Hour)
		return 0
	case "ready-ignore-term-tree":
		// A command that ignores SIGTERM and has a child that does too.
		signal.Ignore(syscall.SIGTERM)
		if _, err := syscall.ForkExec("/helper", []string{"/helper", "ignore-term"}, &syscall.ProcAttr{Files: []uintptr{0, 1, 2}}); err != nil {
			fmt.Println(errnoName(err))
			return 1
		}
		fmt.Println("ready")
		time.Sleep(time.Hour)
		return 0
	case "ignore-term":
		signal.Ignore(syscall.SIGTERM)
		time.Sleep(time.Hour)
		return 0
	case "background-ignore-term":
		// A child that ignores SIGTERM outlives its parent, which ends at
		// once: it is ended by the kill of what is left.
		_, err := syscall.ForkExec("/helper", []string{"/helper", "ignore-term"}, &syscall.ProcAttr{Files: []uintptr{0, 1, 2}})
		if err != nil {
			fmt.Println(errnoName(err))
			return 1
		}
		return 0
	case "mounts":
		return doMounts()
	case "stat":
		// stat PATH: the owner and mode of a file, as the command sees them.
		var st unix.Stat_t
		if err := unix.Stat(args[0], &st); err != nil {
			fmt.Println("error:", errnoName(err))
			return 1
		}
		fmt.Println(st.Uid, st.Gid, fmt.Sprintf("%o", st.Mode&0o7777))
		return 0
	case "segv":
		raise(syscall.SIGSEGV)
		return 0
	case "abort":
		raise(syscall.SIGABRT)
		return 0
	case "raise":
		// raise N: end by signal N, as a program without a handler does.
		n, _ := strconv.Atoi(args[0])
		raise(syscall.Signal(n))
		return 0
	case "background":
		// A child that outlives its parent, which ends at once.
		_, err := syscall.ForkExec("/helper", []string{"/helper", "sleep"}, &syscall.ProcAttr{Files: []uintptr{0, 1, 2}})
		if err != nil {
			fmt.Println(errnoName(err))
			return 1
		}
		return 0
	case "orphan-parent":
		// Makes a child that ends at once and ends itself without waiting
		// for it: the child is an orphan of process 1 for a moment.
		_, _ = syscall.ForkExec("/helper", []string{"/helper", "exit", "0"}, &syscall.ProcAttr{Files: []uintptr{0, 1, 2}})
		return 0
	case "zombies":
		// Orphans the children of a child, waits, and counts the processes
		// that are zombies: process 1 reaps them.
		var ws syscall.WaitStatus
		for i := 0; i < 8; i++ {
			pid, err := syscall.ForkExec("/helper", []string{"/helper", "orphan-parent"}, &syscall.ProcAttr{Files: []uintptr{0, 1, 2}})
			if err != nil {
				fmt.Println(errnoName(err))
				return 1
			}
			_, _ = syscall.Wait4(pid, &ws, 0, nil)
		}
		time.Sleep(time.Second)
		fmt.Println(countZombies())
		return 0
	case "init-secrets":
		// What the command can learn from process 1.
		_, err := os.Readlink("/proc/1/exe")
		fmt.Println("exe", errnoName(err))
		_, err = os.ReadDir("/proc/1/fd")
		fmt.Println("fd", errnoName(err))
		f, err := os.Open("/proc/1/mem")
		if f != nil {
			f.Close()
		}
		fmt.Println("mem", errnoName(err))
		return 0
	case "forkbomb-forever":
		// Keeps trying to make processes until it is killed: the leaf stays
		// at its limit for as long as the command runs.
		for {
			_, err := syscall.ForkExec("/helper", []string{"/helper", "sleep"}, &syscall.ProcAttr{Files: []uintptr{0, 1, 2}})
			if err != nil {
				time.Sleep(time.Millisecond)
			}
		}
	case "signal-init":
		// Every signal there is, to process 1, which is the init.
		for sig := 1; sig <= 64; sig++ {
			_ = syscall.Kill(1, syscall.Signal(sig))
		}
		fmt.Println("done")
		return 0
	case "sigqueue-init":
		// A fault signal to process 1 that the runtime cannot tell from a
		// real fault: queued with rt_sigqueueinfo, so that its code is not
		// the one of kill(2). The struct is siginfo_t: signal, errno and
		// code, then the rest zero; the code SI_QUEUE is -1.
		var info [128]byte
		binary.NativeEndian.PutUint32(info[0:], uint32(unix.SIGSEGV))
		binary.NativeEndian.PutUint32(info[8:], 0xffffffff)
		_, _, errno := unix.RawSyscall(unix.SYS_RT_SIGQUEUEINFO, 1, uintptr(unix.SIGSEGV), uintptr(unsafe.Pointer(&info[0])))
		if errno != 0 {
			fmt.Println("refused", errnoName(errno))
			return 0
		}
		fmt.Println("sent")
		// Waits for the end of the sandbox, which is the init's: a command
		// that ends first would hide what became of the init.
		time.Sleep(time.Hour)
		return 0
	case "forkbomb":
		return forkBomb()
	case "userns":
		err := unix.Unshare(unix.CLONE_NEWUSER)
		fmt.Println(errnoName(err))
		return 0
	case "socket":
		domain, _ := strconv.Atoi(args[0])
		fd, err := unix.Socket(domain, unix.SOCK_STREAM, 0)
		if err == nil {
			unix.Close(fd)
		}
		fmt.Println(errnoName(err))
		return 0
	case "inotify":
		// Makes instances until the kernel refuses one: how many, then why.
		n := 0
		var last error
		for ; n < 4096; n++ {
			if _, err := unix.InotifyInit1(unix.IN_CLOEXEC); err != nil {
				last = err
				break
			}
		}
		fmt.Println(n, errnoName(last))
		return 0
	case "fanotify":
		_, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF, 0)
		fmt.Println(errnoName(err))
		return 0
	case "write":
		// write PATH: create a file and say how it went.
		err := os.WriteFile(args[0], []byte("x"), 0o644)
		fmt.Println(errnoName(err))
		return 0
	case "cat":
		b, err := os.ReadFile(args[0])
		if err != nil {
			fmt.Println("error:", errnoName(err))
			return 1
		}
		fmt.Print(string(b))
		return 0
	case "fill":
		// fill PATH BYTES: write that many bytes, say how it went.
		n, _ := strconv.Atoi(args[1])
		f, err := os.Create(args[0])
		if err != nil {
			fmt.Println(errnoName(err))
			return 0
		}
		defer f.Close()
		chunk := make([]byte, 64<<10)
		for written := 0; written < n; written += len(chunk) {
			if _, err := f.Write(chunk); err != nil {
				fmt.Println(errnoName(err))
				return 0
			}
		}
		fmt.Println("ok")
		return 0
	case "oom":
		for {
			b := make([]byte, 8<<20)
			for i := 0; i < len(b); i += 4096 {
				b[i] = 1
			}
			oomHold = append(oomHold, b)
		}
	case "stdout-flood":
		// Write much more than a pipe holds.
		buf := make([]byte, 1<<20)
		for i := 0; i < 8; i++ {
			os.Stdout.Write(buf)
		}
		return 0
	case "mknod":
		err := unix.Mknod("/dev/x", unix.S_IFCHR|0o666, int(unix.Mkdev(1, 3)))
		fmt.Println(errnoName(err))
		return 0
	}
	fmt.Fprintf(os.Stderr, "unknown helper mode %q\n", mode)
	return 2
}

// raise ends the process by the signal as a program with no handler does:
// the Go runtime handles several of them, and turns a few into an exit with a
// status, which is not what a test of the exit status is about.
func raise(sig syscall.Signal) {
	var dfl [4]uintptr
	_, _, _ = syscall.RawSyscall6(unix.SYS_RT_SIGACTION, uintptr(sig), uintptr(unsafe.Pointer(&dfl[0])), 0, 8, 0, 0)
	_ = syscall.Kill(os.Getpid(), sig)
	time.Sleep(5 * time.Second)
}

// countZombies counts the processes of the sandbox that have ended and were
// not waited for.
func countZombies() int {
	n := 0
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		// pid (comm) state ...: the command name may hold spaces and brackets.
		i := strings.LastIndexByte(string(b), ')')
		if i >= 0 && i+2 < len(b) && b[i+2] == 'Z' {
			n++
		}
	}
	return n
}

// errnoName names an error by its errno; "ok" for nil.
func errnoName(err error) string {
	if err == nil {
		return "ok"
	}
	if e, ok := err.(syscall.Errno); ok {
		if n := unix.ErrnoName(e); n != "" {
			return n
		}
	}
	if pe, ok := err.(*os.PathError); ok {
		return errnoName(pe.Err)
	}
	return err.Error()
}

// doReport prints a report of this process.
func doReport() int {
	r := report{Pid: os.Getpid(), Ppid: os.Getppid(), Uid: os.Getuid(), Gid: os.Getgid(), Status: map[string]string{}, Fds: map[string]string{}}
	if b, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if k, v, ok := strings.Cut(line, ":"); ok {
				r.Status[k] = strings.TrimSpace(v)
			}
		}
	}
	if b, err := os.ReadFile("/proc/self/cgroup"); err == nil {
		r.Cgroup = strings.TrimSpace(string(b))
	}
	r.Hostname, _ = os.Hostname()
	var lim unix.Rlimit
	if unix.Getrlimit(unix.RLIMIT_NOFILE, &lim) == nil {
		r.Nofile = [2]uint64{lim.Cur, lim.Max}
	}
	if unix.Getrlimit(unix.RLIMIT_CORE, &lim) == nil {
		r.Core = [2]uint64{lim.Cur, lim.Max}
	}
	if entries, err := os.ReadDir("/proc/self/fd"); err == nil {
		for _, e := range entries {
			target, _ := os.Readlink("/proc/self/fd/" + e.Name())
			r.Fds[e.Name()] = target
		}
	}
	r.Env = os.Environ()
	// -1 when keyctl fails, which the filter of the profiles default and
	// compat makes it do: only a sandbox without a filter can look.
	var kerr error
	r.Keyring, kerr = unix.KeyctlGetKeyringID(unix.KEY_SPEC_SESSION_KEYRING, false)
	if kerr != nil {
		r.KeyringErr = errnoName(kerr)
	}
	r.Cwd, _ = os.Getwd()
	if b, err := os.ReadFile("/proc/self/limits"); err == nil {
		r.Limits = string(b)
	}
	if b, err := os.ReadFile("/proc/self/oom_score_adj"); err == nil {
		r.OOMScoreAdj = strings.TrimSpace(string(b))
	}
	// Not read unless the calls answer: a test then fails on the marks, and
	// never passes on a zero that nothing wrote.
	r.Nice, r.Sched = noValue, noValue
	// getpriority returns 20 - nice, so that it is never negative.
	if raw, _, errno := unix.RawSyscall(unix.SYS_GETPRIORITY, unix.PRIO_PROCESS, 0, 0); errno == 0 {
		r.Nice = 20 - int(raw)
	}
	if p, _, errno := unix.RawSyscall(unix.SYS_SCHED_GETSCHEDULER, 0, 0, 0); errno == 0 {
		r.Sched = int(p)
	}
	if b, err := os.ReadFile("/proc/self/mountinfo"); err == nil {
		r.Mounts = string(b)
	}
	if entries, err := os.ReadDir("/sys/class/net"); err == nil {
		for _, e := range entries {
			r.Ifaces = append(r.Ifaces, e.Name())
		}
	}
	b, err := json.Marshal(r)
	if err != nil {
		return 1
	}
	fmt.Println(string(b))
	return 0
}

// forkBomb starts processes until the kernel refuses one, then reports how
// many it made. The children sleep until the parent is killed with the rest
// of the sandbox.
func forkBomb() int {
	made := 0
	for i := 0; i < 4096; i++ {
		pid, err := syscall.ForkExec("/helper", []string{"/helper", "sleep"}, &syscall.ProcAttr{Files: []uintptr{0, 1, 2}})
		if err != nil {
			break
		}
		_ = pid
		made++
	}
	fmt.Println(made)
	return 0
}

// mountReport is what the "mounts" mode finds out about the file system the
// sandbox built.
type mountReport struct {
	// Kcore and Sysrq say what reading the masked files gives: "empty", or
	// "absent" when the kernel has no such file, or what else came.
	Kcore, Sysrq string
	// Firmware is the same for the listing of /sys/firmware.
	Firmware string
	// WriteBack is the answer of an attempt to write /proc/sys/user/
	// max_user_namespaces, and NsLimit the value read afterwards.
	WriteBack, NsLimit string
	// Mounts maps the mount points asked about to what mountinfo says.
	Mounts map[string]mountFact
	// Devs and Links describe /dev.
	Devs  map[string]devFact
	Links map[string]string
}

type mountFact struct {
	// Exists says that the directory is in the sandbox; Mounted that a mount
	// covers it, with the options of the mount.
	Exists, Mounted bool
	Opts            []string
}

type devFact struct {
	Char         bool
	Major, Minor uint32
}

// readState says what reading a masked file gives.
func readState(path string) string {
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "absent"
	case err != nil:
		return errnoName(err)
	case len(b) == 0:
		return "empty"
	}
	return fmt.Sprintf("%d bytes", len(b))
}

// unescapeMountinfo undoes the octal escapes of a path in mountinfo.
func unescapeMountinfo(s string) string {
	return strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(s)
}

// doMounts reports the masks, the mount options and the devices.
func doMounts() int {
	r := mountReport{Mounts: map[string]mountFact{}, Devs: map[string]devFact{}, Links: map[string]string{}}
	r.Kcore = readState("/proc/kcore")
	r.Sysrq = readState("/proc/sysrq-trigger")
	switch entries, err := os.ReadDir("/sys/firmware"); {
	case errors.Is(err, fs.ErrNotExist):
		r.Firmware = "absent"
	case err != nil:
		r.Firmware = errnoName(err)
	case len(entries) == 0:
		r.Firmware = "empty"
	default:
		r.Firmware = fmt.Sprintf("%d entries", len(entries))
	}

	const limit = "/proc/sys/user/max_user_namespaces"
	f, err := os.OpenFile(limit, os.O_WRONLY, 0)
	if err == nil {
		_, err = f.WriteString("10000")
		f.Close()
	}
	r.WriteBack = errnoName(err)
	if b, err := os.ReadFile(limit); err == nil {
		r.NsLimit = strings.TrimSpace(string(b))
	}

	mi, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		fmt.Fprintln(os.Stderr, "mountinfo:", err)
		return 1
	}
	byPoint := map[string][]string{}
	for _, line := range strings.Split(string(mi), "\n") {
		if fields := strings.Fields(line); len(fields) > 6 {
			// The last mount at a point is the one that is seen.
			byPoint[unescapeMountinfo(fields[4])] = strings.Split(fields[5], ",")
		}
	}
	for _, p := range []string{"/", "/proc", "/proc/sys", "/proc/fs", "/proc/irq", "/proc/bus", "/sys", "/dev", "/tmp", "/workspace"} {
		_, err := os.Stat(p)
		opts, mounted := byPoint[p]
		r.Mounts[p] = mountFact{Exists: err == nil, Mounted: mounted, Opts: opts}
	}
	for _, name := range []string{"null", "zero", "full", "random", "urandom", "tty"} {
		var st unix.Stat_t
		if err := unix.Stat("/dev/"+name, &st); err != nil {
			continue
		}
		r.Devs[name] = devFact{Char: st.Mode&unix.S_IFMT == unix.S_IFCHR, Major: unix.Major(uint64(st.Rdev)), Minor: unix.Minor(uint64(st.Rdev))}
	}
	for _, name := range []string{"ptmx", "fd", "stdin", "stdout", "stderr"} {
		if target, err := os.Readlink("/dev/" + name); err == nil {
			r.Links[name] = target
		}
	}
	b, err := json.Marshal(r)
	if err != nil {
		return 1
	}
	fmt.Println(string(b))
	return 0
}
