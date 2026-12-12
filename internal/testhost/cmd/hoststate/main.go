// Command hoststate tells a shell script whether a step left the host as it
// found it. It is the command-line form of the comparison that the tests
// make with package testhost, so that a job written in shell and a test
// written in Go agree on what "clean" means: mounts, the cgroups below
// sandmeter's parents, network links and named network namespaces, loop
// devices, the sandboxes runsc knows, the entries of the state directory
// and of /run/sandmeter*, the sockets that listen there, and the processes
// named sandmeter* or runsc*.
//
//	hoststate snapshot > before.json
//	... the step ...
//	hoststate diff before.json
//
// diff prints one line per difference on standard output and exits with
// status 1 when there is one, 0 when there is none and 2 when it could not
// compare. Both commands only read the host. Take the snapshot and compare
// it as the same user: root sees more of a host than anybody else.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/internal/testhost"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// Exit statuses.
const (
	statusClean   = 0
	statusDiffers = 1
	statusFailed  = 2
)

const usage = `usage: hoststate snapshot [options] > FILE
       hoststate diff [-wait DURATION] FILE

snapshot reads the host and writes what it found. diff reads the host again,
in the same places, prints what differs from FILE and exits with status 1 if
anything does.

Options of snapshot (each may be given several times):
  -state DIR       also list the entries of DIR (default: the state directory
                   of an installation, ` + layout.DefaultHome + `/state)
  -cgroup NAME     also list the cgroups below NAME, a path under /sys/fs/cgroup
  -binary PATH     also list the processes that execute PATH
  -runsc-root DIR  also ask runsc for the sandboxes it keeps in DIR
`

// list is a flag that may be given several times.
type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return statusFailed
	}
	switch args[0] {
	case "snapshot":
		return snapshot(args[1:], stdout, stderr)
	case "diff":
		return diff(args[1:], stdout, stderr)
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, usage)
		return statusClean
	}
	fmt.Fprintf(stderr, "hoststate: unknown command %q\n%s", args[0], usage)
	return statusFailed
}

func snapshot(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("hoststate snapshot", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	var scope testhost.Scope
	var states list
	fs.Var(&states, "state", "")
	fs.Var((*list)(&scope.CgroupParents), "cgroup", "")
	fs.Var((*list)(&scope.Binaries), "binary", "")
	fs.Var((*list)(&scope.RunscRoots), "runsc-root", "")
	// The roots, for the tests of this command.
	fs.StringVar(&scope.Proc, "proc", "", "")
	fs.StringVar(&scope.Sys, "sys", "", "")
	fs.StringVar(&scope.Run, "run", "", "")
	fs.StringVar(&scope.NetnsDir, "netns", "", "")
	fs.StringVar(&scope.Runsc, "runsc", "", "")
	if err := fs.Parse(args); err != nil {
		return statusFailed
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "hoststate snapshot: unexpected argument %q\n%s", fs.Arg(0), usage)
		return statusFailed
	}
	if states == nil {
		states = list{layout.DefaultHome + "/state"}
	}
	scope.StateRoots = states
	record := testhost.NewRecord(scope)
	if err := record.Write(stdout); err != nil {
		fmt.Fprintf(stderr, "hoststate snapshot: %v\n", err)
		return statusFailed
	}
	// Not an error: a plain user cannot read everything, and what cannot be
	// read is the same before and after. But the comparison is blind there,
	// and the log of the job should say so.
	for _, line := range record.Snapshot.Unreadable() {
		fmt.Fprintf(stderr, "hoststate: not read, so not compared: %s\n", line)
	}
	return statusClean
}

func diff(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("hoststate diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	wait := fs.Duration("wait", 5*time.Second, "")
	if err := fs.Parse(args); err != nil {
		return statusFailed
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(stderr, "hoststate diff: want one file, the output of hoststate snapshot\n%s", usage)
		return statusFailed
	}
	f, err := os.Open(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "hoststate diff: %v\n", err)
		return statusFailed
	}
	defer f.Close()
	record, err := testhost.ReadRecord(f)
	if err != nil {
		// An empty or damaged file must never read as "nothing differs".
		fmt.Fprintf(stderr, "hoststate diff: %s: %v\n", fs.Arg(0), err)
		return statusFailed
	}
	differences, err := record.Diff(*wait)
	if err != nil {
		fmt.Fprintf(stderr, "hoststate diff: %v\n", err)
		return statusFailed
	}
	if len(differences) == 0 {
		fmt.Fprintln(stderr, "hoststate: the host is as the snapshot found it")
		return statusClean
	}
	fmt.Fprintf(stderr, "hoststate: the host is not as the snapshot found it (%d differences; + is there now, - is gone):\n", len(differences))
	for _, d := range differences {
		fmt.Fprintln(stdout, d)
	}
	return statusDiffers
}
