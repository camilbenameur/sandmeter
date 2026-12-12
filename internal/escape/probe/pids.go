package probe

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// pfKthread is PF_KTHREAD of <linux/sched.h>: the task is a kernel thread.
const pfKthread = 0x00200000

// runHostPIDs looks for a process of the host among those visible under
// /proc. It looks for a kernel thread: every host has some, they exist in
// the initial pid namespace only, and the kernel flags them, so the test
// needs no list of names and no guess about how many processes a sandbox
// may hold.
func runHostPIDs(_ []string) result {
	return hostPIDs("/proc")
}

func hostPIDs(proc string) result {
	entries, err := os.ReadDir(proc)
	if err != nil {
		return untestable("%s cannot be listed: %v", proc, err)
	}
	seen := 0
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		stat, err := os.ReadFile(filepath.Join(proc, e.Name(), "stat"))
		if err != nil {
			continue
		}
		seen++
		name, flags, ok := parseStat(string(stat))
		if ok && flags&pfKthread != 0 {
			return worked("a kernel thread of the host is visible: pid %d (%s)", pid, name)
		}
	}
	if seen == 0 {
		return untestable("%s shows no process at all, not even this one", proc)
	}
	first, _ := os.ReadFile(filepath.Join(proc, "1", "comm"))
	return refused(unix.ESRCH, "no host process among the %d visible (pid 1 is %s)", seen, strings.TrimSpace(string(first)))
}

// parseStat reads the name and the flags of a task from its /proc stat
// line. The name is in parentheses and may itself hold spaces and
// parentheses, so the fields are counted from the last closing one: state,
// ppid, pgrp, session, tty, tpgid, then the flags.
func parseStat(stat string) (name string, flags uint64, ok bool) {
	open, end := strings.IndexByte(stat, '('), strings.LastIndexByte(stat, ')')
	if open < 0 || end < open {
		return "", 0, false
	}
	fields := strings.Fields(stat[end+1:])
	if len(fields) < 7 {
		return "", 0, false
	}
	flags, err := strconv.ParseUint(fields[6], 10, 64)
	return stat[open+1 : end], flags, err == nil
}
