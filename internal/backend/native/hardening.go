//go:build linux

package native

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// What the init takes from the process that started it, and what it does not
// leave to the host's unit file.
//
// A sandbox starts as a child of the supervisor, which runs under whatever
// the host's service manager gave it: a limit on processes, a nice value, a
// scheduling policy, a score for the out-of-memory killer. Left alone the
// sandbox inherits all of it, and the same policy then gives a different
// sandbox on every host. Worse, a unit that makes the service immune to the
// OOM killer, or runs it in a real-time class, would pass that to a command.
// So the init sets every one of them to a value of its own, never above what
// it inherited: an unprivileged process can only lower a hard limit, raise a
// nice value or move to a lower class, and that is all this does.
//
// Invariant: a command starts with the resource limits of limitTable
// (capped by the hard limits the supervisor has), a nice value of at least
// 0, a normal scheduling class, and an OOM score adjustment of at least
// oomScoreFloor. The supervisor reads the limits and the score back from the
// kernel before it lets the command run.

// initUmask is the file creation mask of the init and of the command, which
// decides the mode of the files a command makes: not the launcher's.
const initUmask = 0o22

// supervisorHardLimit returns the hard limit of the calling process for a
// resource: what a child it starts inherited as its own ceiling.
func supervisorHardLimit(resource int) (uint64, error) {
	var l unix.Rlimit
	if err := unix.Getrlimit(resource, &l); err != nil {
		return 0, err
	}
	return l.Max, nil
}

// unlimited is the value of a limit that is not one.
const unlimited = ^uint64(0)

// processLimit is one entry of the table of resource limits.
type processLimit struct {
	// Resource is the RLIMIT_ constant and Name its line in
	// /proc/<pid>/limits.
	Resource int
	Name     string
	// Soft and Hard are the values wanted; each is capped by the hard limit
	// the process inherited.
	Soft, Hard uint64
}

// limitTable is the table of resource limits of a sandbox: the defaults of a
// stock kernel where a limit has one, no limit elsewhere (the cgroup bounds
// what the limit would bound), a core file of 1 byte and no way to take a
// real-time priority or a lower nice value.
func limitTable() []processLimit {
	return []processLimit{
		{unix.RLIMIT_CPU, "Max cpu time", unlimited, unlimited},
		{unix.RLIMIT_FSIZE, "Max file size", unlimited, unlimited},
		{unix.RLIMIT_DATA, "Max data size", unlimited, unlimited},
		{unix.RLIMIT_STACK, "Max stack size", 8 << 20, unlimited},
		// 1 and not 0: a core pattern that pipes to a program is run for a
		// limit of 0 and not for 1.
		{unix.RLIMIT_CORE, "Max core file size", 1, 1},
		{unix.RLIMIT_NPROC, "Max processes", unlimited, unlimited},
		{unix.RLIMIT_NOFILE, "Max open files", maxOpenFiles, maxOpenFiles},
		{unix.RLIMIT_MEMLOCK, "Max locked memory", 8 << 20, 8 << 20},
		{unix.RLIMIT_AS, "Max address space", unlimited, unlimited},
		{unix.RLIMIT_SIGPENDING, "Max pending signals", 1 << 16, 1 << 16},
		{unix.RLIMIT_MSGQUEUE, "Max msgqueue size", 819200, 819200},
		{unix.RLIMIT_NICE, "Max nice priority", 0, 0},
		{unix.RLIMIT_RTPRIO, "Max realtime priority", 0, 0},
	}
}

// limitFor returns the soft and hard limit to set for an entry of the table
// when the process inherited the hard limit inheritedHard: never above it.
func limitFor(l processLimit, inheritedHard uint64) (soft, hard uint64) {
	hard = min(l.Hard, inheritedHard)
	soft = min(l.Soft, hard)
	return soft, hard
}

// applyLimits sets every limit of the table on the calling process.
func applyLimits() error {
	for _, l := range limitTable() {
		var cur unix.Rlimit
		if err := unix.Getrlimit(l.Resource, &cur); err != nil {
			return fmt.Errorf("read the limit %q: %w", l.Name, err)
		}
		soft, hard := limitFor(l, cur.Max)
		if err := unix.Setrlimit(l.Resource, &unix.Rlimit{Cur: soft, Max: hard}); err != nil {
			return fmt.Errorf("set the limit %q: %w", l.Name, err)
		}
	}
	return nil
}

// wantedLimits returns what /proc/<pid>/limits must show for a process that
// started with the hard limits hardOf gives, by the name of the line.
func wantedLimits(hardOf func(resource int) (uint64, error)) (map[string]limitPair, error) {
	out := map[string]limitPair{}
	for _, l := range limitTable() {
		hard, err := hardOf(l.Resource)
		if err != nil {
			return nil, fmt.Errorf("read the limit %q of the supervisor: %w", l.Name, err)
		}
		soft, hard := limitFor(l, hard)
		out[l.Name] = limitPair{Soft: soft, Hard: hard}
	}
	return out, nil
}

// limitPair is one line of /proc/<pid>/limits.
type limitPair struct{ Soft, Hard uint64 }

// parseLimits reads the text of /proc/<pid>/limits: the lines after the
// header, each a name, a soft and a hard value ("unlimited" or a number) and
// maybe a unit.
func parseLimits(text string) (map[string]limitPair, error) {
	out := map[string]limitPair{}
	for i, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) == 0 {
			continue
		}
		at := -1
		for j := 1; j+1 < len(f); j++ {
			if _, ok := limitValue(f[j]); ok {
				at = j
				break
			}
		}
		if at < 0 {
			return nil, fmt.Errorf("the limits file has a line that is not a limit: %q", line)
		}
		soft, _ := limitValue(f[at])
		hard, ok := limitValue(f[at+1])
		if !ok {
			return nil, fmt.Errorf("the limits file has a line that is not a limit: %q", line)
		}
		name := strings.Join(f[:at], " ")
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("the limits file lists %q twice", name)
		}
		out[name] = limitPair{Soft: soft, Hard: hard}
	}
	if len(out) == 0 {
		return nil, errors.New("the limits file lists no limit")
	}
	return out, nil
}

// limitValue reads one value of the limits file.
func limitValue(s string) (uint64, bool) {
	if s == "unlimited" {
		return unlimited, true
	}
	v, err := strconv.ParseUint(s, 10, 64)
	return v, err == nil
}

// oomScoreFloor is the lowest OOM score adjustment a sandbox starts with. A
// positive value makes the sandbox's processes the first the kernel's
// out-of-memory killer picks when the whole host is out of memory, before the
// host's own services; the memory limit of the cgroup handles the sandbox's
// own excess. Without CAP_SYS_RESOURCE of the host a process cannot lower
// the value again.
const oomScoreFloor = 500

// oomScoreFor returns the adjustment to set when the process has current: the
// floor, or the current value when it is already higher.
func oomScoreFor(current int) int { return max(current, oomScoreFloor) }

// setOOMScore sets the OOM score adjustment of the calling process through
// the procfs descriptor proc, the one the init mounted for its own pid
// namespace and checked: "self" is then the init.
func setOOMScore(proc int) error {
	const file = "self/oom_score_adj"
	rfd, err := unix.Openat(proc, file, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open the OOM score adjustment: %w", err)
	}
	buf := make([]byte, 16)
	n, err := unix.Read(rfd, buf)
	unix.Close(rfd)
	if err != nil {
		return fmt.Errorf("read the OOM score adjustment: %w", err)
	}
	current, err := strconv.Atoi(strings.TrimSpace(string(buf[:n])))
	if err != nil {
		return fmt.Errorf("the OOM score adjustment reads %q", strings.TrimSpace(string(buf[:n])))
	}
	want := oomScoreFor(current)
	wfd, err := unix.Openat(proc, file, unix.O_WRONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open the OOM score adjustment for writing: %w", err)
	}
	_, err = unix.Write(wfd, []byte(strconv.Itoa(want)))
	unix.Close(wfd)
	if err != nil {
		return fmt.Errorf("set the OOM score adjustment to %d: %w", want, err)
	}
	return nil
}

// priorityToNice turns what getpriority(2) returns, which the kernel offsets
// to stay positive (20 for nice 0), into a nice value.
func priorityToNice(raw int) int { return 20 - raw }

// normalClass says whether a scheduling policy, as sched_getscheduler returns
// it (with a flag bit that is not part of the policy), is one a command may
// keep: the normal class and the two that are only ever less urgent.
func normalClass(policy int) bool {
	switch policy &^ schedResetOnFork {
	case schedOther, schedBatch, schedIdle:
		return true
	}
	return false
}

// Scheduling policies of the kernel, which x/sys does not name.
const (
	schedOther       = 0
	schedBatch       = 3
	schedIdle        = 5
	schedResetOnFork = 0x40000000
)

// hardenScheduling resets what the supervisor's unit may have given it: a
// negative nice value, and a real-time or deadline policy. Both are changes
// in the direction an unprivileged process may take, and both are made on
// every thread, because each belongs to a thread.
func hardenScheduling() error {
	raw, _, errno := unix.RawSyscall(unix.SYS_GETPRIORITY, unix.PRIO_PROCESS, 0, 0)
	if errno != 0 {
		return fmt.Errorf("read the nice value: %w", errno)
	}
	if priorityToNice(int(raw)) < 0 {
		if err := allThreads(unix.SYS_SETPRIORITY, unix.PRIO_PROCESS, 0, 0); err != nil {
			return fmt.Errorf("reset the nice value: %w", err)
		}
	}
	policy, _, errno := unix.RawSyscall(unix.SYS_SCHED_GETSCHEDULER, 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("read the scheduling policy: %w", errno)
	}
	if !normalClass(int(policy)) {
		// struct sched_param is one int, the priority, which is 0 for the normal class.
		var param int32
		if err := allThreads(unix.SYS_SCHED_SETSCHEDULER, 0, schedOther, uintptr(unsafe.Pointer(&param))); err != nil {
			return fmt.Errorf("move to the normal scheduling policy: %w", err)
		}
	}
	return nil
}
