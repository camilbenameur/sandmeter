//go:build integration && linux

package native_test

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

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
	Fds       map[string]string
	Env       []string
	Keyring   int
	Cwd       string
	Mounts    string
	Ifaces    []string
	Hostname2 string
}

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
	case "segv":
		_ = syscall.Kill(os.Getpid(), syscall.SIGSEGV)
		time.Sleep(time.Second)
		return 0
	case "signal-init":
		// Every signal there is, to process 1, which is the init.
		for sig := 1; sig <= 64; sig++ {
			_ = syscall.Kill(1, syscall.Signal(sig))
		}
		fmt.Println("done")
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
		n := 0
		for ; n < 4096; n++ {
			if _, err := unix.InotifyInit1(unix.IN_CLOEXEC); err != nil {
				break
			}
		}
		fmt.Println(n)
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
	r.Keyring, _ = unix.KeyctlGetKeyringID(unix.KEY_SPEC_SESSION_KEYRING, false)
	r.Cwd, _ = os.Getwd()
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
