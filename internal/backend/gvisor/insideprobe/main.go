// Command insideprobe is the program that the root tests of the gVisor
// backend run inside a sandbox, as /bin/probe. It is a separate, static
// program (the tests build it with CGO_ENABLED=0): the test binary itself is
// dynamically linked whenever it is built with the race detector, and the
// image of a sandbox holds no loader.
//
// Each command prints what it saw and never says "ok" on its own account: the
// output is the test's evidence.
package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func main() { os.Exit(run(os.Args[1:])) }

// run is what the program in the sandbox does. Its output is the test's
// evidence: it never says "ok" on its own account.
func run(args []string) int {
	if len(args) == 0 {
		return 2
	}
	arg := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	switch args[0] {
	case "exit":
		n, _ := strconv.Atoi(arg(1))
		return n
	case "write":
		if err := os.WriteFile(arg(1), []byte(arg(2)), 0o644); err != nil {
			fmt.Println("write:", errnoName(err))
			return 1
		}
		fmt.Println("write: ok")
	case "cat":
		b, err := os.ReadFile(arg(1))
		if err != nil {
			fmt.Println("cat:", errnoName(err))
			return 1
		}
		fmt.Print(string(b))
	case "owner":
		var st unix.Stat_t
		if err := unix.Stat(arg(1), &st); err != nil {
			fmt.Println("owner:", errnoName(err))
			return 1
		}
		fmt.Printf("%d:%d\n", st.Uid, st.Gid)
	case "id":
		fmt.Printf("%d:%d\n", os.Getuid(), os.Getgid())
	case "uidmap":
		b, _ := os.ReadFile("/proc/self/uid_map")
		fmt.Println(strings.Join(strings.Fields(string(b)), " "))
	case "ls":
		entries, err := os.ReadDir(arg(1))
		if err != nil {
			fmt.Println("ls:", errnoName(err))
			return 1
		}
		for _, e := range entries {
			fmt.Println(e.Name())
		}
	case "hold":
		n, _ := strconv.Atoi(arg(1))
		time.Sleep(time.Duration(n) * time.Second)
	case "hog":
		mb, _ := strconv.Atoi(arg(1))
		buf := make([]byte, mb<<20)
		for i := 0; i < len(buf); i += 4096 {
			buf[i] = 1
		}
		time.Sleep(time.Minute)
	case "userns":
		// A new user namespace through clone, which is what a program that
		// wants one asks for; unshare cannot be tried from a process of
		// several threads, which a Go program always is.
		cmd := exec.Command("/bin/probe", "exit", "0")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER}
		fmt.Println("clone(CLONE_NEWUSER):", errnoName(cmd.Run()))
	case "alg":
		_, err := unix.Socket(unix.AF_ALG, unix.SOCK_SEQPACKET, 0)
		fmt.Println("socket(AF_ALG):", errnoName(err))
	case "connect":
		c, err := net.DialTimeout("tcp", arg(1), 3*time.Second)
		if err == nil {
			c.Close()
			fmt.Println("connect: connected")
			return 0
		}
		fmt.Println("connect:", err)
	default:
		return 2
	}
	return 0
}

func errnoName(err error) string {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno.Error()
	}
	if err == nil {
		return "ok"
	}
	return err.Error()
}
