//go:build linux && (amd64 || arm64) && !seccomp_stub

package seccomp

import (
	"fmt"
	"sort"
)

// mark is the place of a system call in the profiles. Every call that the
// tables of numbers name, on either architecture, has exactly one.
type mark uint8

const (
	// allowed: the call is allowed in both profiles.
	allowed mark = iota + 1
	// argued: an argument rule decides, the same in both profiles; see
	// argRules.
	argued
	// refused: the call fails with EPERM in both profiles. Somebody decided
	// that a sandboxed command must not make it, and "operation not
	// permitted" is the true answer.
	refused
	// absent: the call fails with ENOSYS in both profiles, on purpose, so
	// that the caller takes the fallback it has for a kernel without it.
	absent
	// unchosen: nobody chose to allow the call. The default profile answers
	// ENOSYS, exactly as for a number it has never heard of. The compat
	// profile allows it: compat keeps the reach of the deny list it replaces,
	// where everything that was not refused went through.
	unchosen
)

// table is the source of both profiles, for amd64 and arm64 alike: a call
// that only one of them has is listed like any other.
//
// The allowed and argued entries are the default profile of the Moby project
// (testdata/moby) for the capabilities of internal/caps: what that profile
// allows without condition, or on amd64 or arm64, or to a process that lacks
// CAP_SYS_ADMIN. The differences are declared one by one in upstream.go and
// a test holds the two together. Nothing reads the upstream file when the
// package is built or used.
//
// A map literal cannot hold a key twice, so a call cannot be in two classes.
// A call the tables name and this table does not, or the reverse, makes
// Named fail: after an update of golang.org/x/sys that brings a new call,
// no profile is built until somebody has given the call a class here. Until
// a kernel's new call has a number in those tables it answers ENOSYS in both
// profiles, like every number that is not listed.
var table = map[string]mark{
	// Allowed, as upstream.
	"accept":                  allowed,
	"accept4":                 allowed,
	"access":                  allowed, // amd64 only
	"alarm":                   allowed, // amd64 only
	"arch_prctl":              allowed, // amd64 only
	"bind":                    allowed,
	"brk":                     allowed,
	"cachestat":               allowed,
	"capget":                  allowed,
	"capset":                  allowed,
	"chdir":                   allowed,
	"chmod":                   allowed, // amd64 only
	"chown":                   allowed, // amd64 only
	"clock_getres":            allowed,
	"clock_gettime":           allowed,
	"clock_nanosleep":         allowed,
	"close":                   allowed,
	"close_range":             allowed,
	"connect":                 allowed,
	"copy_file_range":         allowed,
	"creat":                   allowed, // amd64 only
	"dup":                     allowed,
	"dup2":                    allowed, // amd64 only
	"dup3":                    allowed,
	"epoll_create":            allowed, // amd64 only
	"epoll_create1":           allowed,
	"epoll_ctl":               allowed,
	"epoll_ctl_old":           allowed, // amd64 only
	"epoll_pwait":             allowed,
	"epoll_pwait2":            allowed,
	"epoll_wait":              allowed, // amd64 only
	"epoll_wait_old":          allowed, // amd64 only
	"eventfd":                 allowed, // amd64 only
	"eventfd2":                allowed,
	"execve":                  allowed,
	"execveat":                allowed,
	"exit":                    allowed,
	"exit_group":              allowed,
	"faccessat":               allowed,
	"faccessat2":              allowed,
	"fadvise64":               allowed,
	"fallocate":               allowed,
	"fanotify_mark":           allowed,
	"fchdir":                  allowed,
	"fchmod":                  allowed,
	"fchmodat":                allowed,
	"fchmodat2":               allowed,
	"fchown":                  allowed,
	"fchownat":                allowed,
	"fcntl":                   allowed,
	"fdatasync":               allowed,
	"fgetxattr":               allowed,
	"flistxattr":              allowed,
	"flock":                   allowed,
	"fork":                    allowed, // amd64 only
	"fremovexattr":            allowed,
	"fsetxattr":               allowed,
	"fstat":                   allowed,
	"fstatfs":                 allowed,
	"fsync":                   allowed,
	"ftruncate":               allowed,
	"futex":                   allowed,
	"futex_requeue":           allowed,
	"futex_wait":              allowed,
	"futex_waitv":             allowed,
	"futex_wake":              allowed,
	"futimesat":               allowed, // amd64 only
	"get_robust_list":         allowed,
	"get_thread_area":         allowed, // amd64 only
	"getcpu":                  allowed,
	"getcwd":                  allowed,
	"getdents":                allowed, // amd64 only
	"getdents64":              allowed,
	"getegid":                 allowed,
	"geteuid":                 allowed,
	"getgid":                  allowed,
	"getgroups":               allowed,
	"getitimer":               allowed,
	"getpeername":             allowed,
	"getpgid":                 allowed,
	"getpgrp":                 allowed, // amd64 only
	"getpid":                  allowed,
	"getppid":                 allowed,
	"getpriority":             allowed,
	"getrandom":               allowed,
	"getresgid":               allowed,
	"getresuid":               allowed,
	"getrlimit":               allowed,
	"getrusage":               allowed,
	"getsid":                  allowed,
	"getsockname":             allowed,
	"getsockopt":              allowed,
	"gettid":                  allowed,
	"gettimeofday":            allowed,
	"getuid":                  allowed,
	"getxattr":                allowed,
	"getxattrat":              allowed,
	"inotify_add_watch":       allowed,
	"inotify_init":            allowed, // amd64 only
	"inotify_init1":           allowed,
	"inotify_rm_watch":        allowed,
	"io_cancel":               allowed,
	"io_destroy":              allowed,
	"io_getevents":            allowed,
	"io_pgetevents":           allowed,
	"io_setup":                allowed,
	"io_submit":               allowed,
	"ioprio_get":              allowed,
	"ioprio_set":              allowed,
	"kill":                    allowed,
	"landlock_add_rule":       allowed,
	"landlock_create_ruleset": allowed,
	"landlock_restrict_self":  allowed,
	"lchown":                  allowed, // amd64 only
	"lgetxattr":               allowed,
	"link":                    allowed, // amd64 only
	"linkat":                  allowed,
	"listen":                  allowed,
	"listmount":               allowed,
	"listxattr":               allowed,
	"listxattrat":             allowed,
	"llistxattr":              allowed,
	"lremovexattr":            allowed,
	"lseek":                   allowed,
	"lsetxattr":               allowed,
	"lstat":                   allowed, // amd64 only
	"madvise":                 allowed,
	"map_shadow_stack":        allowed,
	"membarrier":              allowed,
	"memfd_create":            allowed,
	"memfd_secret":            allowed,
	"mincore":                 allowed,
	"mkdir":                   allowed, // amd64 only
	"mkdirat":                 allowed,
	"mknod":                   allowed, // amd64 only
	"mknodat":                 allowed,
	"mlock":                   allowed,
	"mlock2":                  allowed,
	"mlockall":                allowed,
	"mmap":                    allowed,
	"mprotect":                allowed,
	"mq_getsetattr":           allowed,
	"mq_notify":               allowed,
	"mq_open":                 allowed,
	"mq_timedreceive":         allowed,
	"mq_timedsend":            allowed,
	"mq_unlink":               allowed,
	"mremap":                  allowed,
	"mseal":                   allowed,
	"msgctl":                  allowed,
	"msgget":                  allowed,
	"msgrcv":                  allowed,
	"msgsnd":                  allowed,
	"msync":                   allowed,
	"munlock":                 allowed,
	"munlockall":              allowed,
	"munmap":                  allowed,
	"nanosleep":               allowed,
	"newfstatat":              allowed,
	"open":                    allowed, // amd64 only
	"openat":                  allowed,
	"openat2":                 allowed,
	"pause":                   allowed, // amd64 only
	"pidfd_open":              allowed,
	"pidfd_send_signal":       allowed,
	"pipe":                    allowed, // amd64 only
	"pipe2":                   allowed,
	"pkey_alloc":              allowed,
	"pkey_free":               allowed,
	"pkey_mprotect":           allowed,
	"poll":                    allowed, // amd64 only
	"ppoll":                   allowed,
	"prctl":                   allowed,
	"pread64":                 allowed,
	"preadv":                  allowed,
	"preadv2":                 allowed,
	"process_mrelease":        allowed,
	"pselect6":                allowed,
	"pwrite64":                allowed,
	"pwritev":                 allowed,
	"pwritev2":                allowed,
	"read":                    allowed,
	"readahead":               allowed,
	"readlink":                allowed, // amd64 only
	"readlinkat":              allowed,
	"readv":                   allowed,
	"recvfrom":                allowed,
	"recvmmsg":                allowed,
	"recvmsg":                 allowed,
	"remap_file_pages":        allowed,
	"removexattr":             allowed,
	"removexattrat":           allowed,
	"rename":                  allowed, // amd64 only
	"renameat":                allowed,
	"renameat2":               allowed,
	"restart_syscall":         allowed,
	"rmdir":                   allowed, // amd64 only
	"rseq":                    allowed,
	"rt_sigaction":            allowed,
	"rt_sigpending":           allowed,
	"rt_sigprocmask":          allowed,
	"rt_sigqueueinfo":         allowed,
	"rt_sigreturn":            allowed,
	"rt_sigsuspend":           allowed,
	"rt_sigtimedwait":         allowed,
	"rt_tgsigqueueinfo":       allowed,
	"sched_get_priority_max":  allowed,
	"sched_get_priority_min":  allowed,
	"sched_getaffinity":       allowed,
	"sched_getattr":           allowed,
	"sched_getparam":          allowed,
	"sched_getscheduler":      allowed,
	"sched_rr_get_interval":   allowed,
	"sched_setaffinity":       allowed,
	"sched_setattr":           allowed,
	"sched_setparam":          allowed,
	"sched_setscheduler":      allowed,
	"sched_yield":             allowed,
	"seccomp":                 allowed,
	"select":                  allowed, // amd64 only
	"semctl":                  allowed,
	"semget":                  allowed,
	"semop":                   allowed,
	"semtimedop":              allowed,
	"sendfile":                allowed,
	"sendmmsg":                allowed,
	"sendmsg":                 allowed,
	"sendto":                  allowed,
	"set_robust_list":         allowed,
	"set_thread_area":         allowed, // amd64 only
	"set_tid_address":         allowed,
	"setfsgid":                allowed,
	"setfsuid":                allowed,
	"setgid":                  allowed,
	"setgroups":               allowed,
	"setitimer":               allowed,
	"setpgid":                 allowed,
	"setpriority":             allowed,
	"setregid":                allowed,
	"setresgid":               allowed,
	"setresuid":               allowed,
	"setreuid":                allowed,
	"setsid":                  allowed,
	"setsockopt":              allowed,
	"setuid":                  allowed,
	"setxattr":                allowed,
	"setxattrat":              allowed,
	"shmat":                   allowed,
	"shmctl":                  allowed,
	"shmdt":                   allowed,
	"shmget":                  allowed,
	"shutdown":                allowed,
	"sigaltstack":             allowed,
	"signalfd":                allowed, // amd64 only
	"signalfd4":               allowed,
	"splice":                  allowed,
	"stat":                    allowed, // amd64 only
	"statfs":                  allowed,
	"statmount":               allowed,
	"statx":                   allowed,
	"symlink":                 allowed, // amd64 only
	"symlinkat":               allowed,
	"sync":                    allowed,
	"sync_file_range":         allowed,
	"syncfs":                  allowed,
	"sysinfo":                 allowed,
	"tee":                     allowed,
	"tgkill":                  allowed,
	"time":                    allowed, // amd64 only
	"timer_create":            allowed,
	"timer_delete":            allowed,
	"timer_getoverrun":        allowed,
	"timer_gettime":           allowed,
	"timer_settime":           allowed,
	"timerfd_create":          allowed,
	"timerfd_gettime":         allowed,
	"timerfd_settime":         allowed,
	"times":                   allowed,
	"tkill":                   allowed,
	"truncate":                allowed,
	"umask":                   allowed,
	"uname":                   allowed,
	"unlink":                  allowed, // amd64 only
	"unlinkat":                allowed,
	"uretprobe":               allowed, // amd64 only
	"utime":                   allowed, // amd64 only
	"utimensat":               allowed,
	"utimes":                  allowed, // amd64 only
	"vfork":                   allowed, // amd64 only
	"vmsplice":                allowed,
	"wait4":                   allowed,
	"waitid":                  allowed,
	"write":                   allowed,
	"writev":                  allowed,

	// Decided by an argument rule.
	"clone":       argued,
	"ioctl":       argued,
	"personality": argued,
	"prlimit64":   argued,
	"setrlimit":   argued,
	"socket":      argued,
	"socketpair":  argued,

	// Refused: mounts and root changes, by the old interface and the new.
	// The sandbox has its view of the filesystem before the filter is
	// installed, and the command has no reason to change it. chroot needs
	// CAP_SYS_CHROOT, which internal/caps does not keep.
	"chroot":         refused,
	"fsconfig":       refused,
	"fsmount":        refused,
	"fsopen":         refused,
	"fspick":         refused,
	"mount":          refused,
	"mount_setattr":  refused,
	"move_mount":     refused,
	"open_tree":      refused,
	"open_tree_attr": refused,
	"pivot_root":     refused,
	"umount2":        refused,

	// Refused: namespaces. Creating or joining one gives capabilities
	// inside it, which opens kernel code that a command otherwise cannot
	// reach. clone with a namespace flag is refused by its argument rule,
	// and clone3 is absent.
	"setns":   refused,
	"unshare": refused,

	// Refused: file handles. open_by_handle_at goes around the checks made
	// on a path, and name_to_handle_at makes the handles.
	"name_to_handle_at": refused,
	"open_by_handle_at": refused,

	// Refused: kernel code and the state of the machine.
	"delete_module":   refused,
	"finit_module":    refused,
	"init_module":     refused,
	"kexec_file_load": refused,
	"kexec_load":      refused,
	"reboot":          refused,
	"swapoff":         refused,
	"swapon":          refused,

	// Refused: large parts of the kernel that a command does not need. bpf
	// and perf_event_open; userfaultfd, which exploits use to stall the
	// kernel; io_uring, which has a long history of privilege escalations
	// and performs operations, opening a socket among them, that never
	// pass through the filter as system calls. No profile may lose these
	// three: the socket rule would mean nothing.
	"bpf":               refused,
	"io_uring_enter":    refused,
	"io_uring_register": refused,
	"io_uring_setup":    refused,
	"perf_event_open":   refused,
	"userfaultfd":       refused,

	// Refused: kernel keyrings, which no namespace separates.
	"add_key":     refused,
	"keyctl":      refused,
	"request_key": refused,

	// Refused: reading or changing another process. pidfd_getfd copies a
	// descriptor out of another process, process_madvise acts on its
	// memory, kcmp compares kernel objects of two processes.
	"kcmp":              refused,
	"pidfd_getfd":       refused,
	"process_madvise":   refused,
	"process_vm_readv":  refused,
	"process_vm_writev": refused,
	"ptrace":            refused,

	// Refused: what belongs to the whole host. The kernel log, process
	// accounting, the clocks, quotas, the terminal.
	"acct":           refused,
	"adjtimex":       refused,
	"clock_adjtime":  refused,
	"clock_settime":  refused,
	"lookup_dcookie": refused,
	"quotactl":       refused,
	"quotactl_fd":    refused,
	"settimeofday":   refused,
	"syslog":         refused,
	"vhangup":        refused,

	// Refused: the attributes a security module keeps for the process.
	"lsm_set_self_attr": refused,

	// Refused: raw port access on x86, and calls that old kernels had.
	"_sysctl":    refused, // amd64 only
	"ioperm":     refused, // amd64 only
	"iopl":       refused, // amd64 only
	"nfsservctl": refused,
	"uselib":     refused, // amd64 only

	// Absent: clone3 takes its flags through a pointer, which a filter
	// cannot read. With ENOSYS the C library falls back to clone, whose
	// flags are in a register and pass through the rule.
	"clone3": absent,

	// Unchosen: upstream allows these only to a process with a capability
	// that internal/caps does not keep.
	"fanotify_init":           unchosen, // CAP_SYS_ADMIN
	"get_mempolicy":           unchosen, // CAP_SYS_NICE
	"lsm_get_self_attr":       unchosen, // CAP_SYS_ADMIN
	"lsm_list_modules":        unchosen, // CAP_SYS_ADMIN
	"mbind":                   unchosen, // CAP_SYS_NICE
	"set_mempolicy":           unchosen, // CAP_SYS_NICE
	"set_mempolicy_home_node": unchosen, // CAP_SYS_NICE
	"setdomainname":           unchosen, // CAP_SYS_ADMIN
	"sethostname":             unchosen, // CAP_SYS_ADMIN

	// Unchosen: upstream allows it on x86, and this table does not; see
	// upstream.go.
	"modify_ldt": unchosen, // amd64 only

	// Unchosen: upstream does not allow these at all.
	"afs_syscall":      unchosen, // amd64 only
	"create_module":    unchosen, // amd64 only
	"file_getattr":     unchosen,
	"file_setattr":     unchosen,
	"get_kernel_syms":  unchosen, // amd64 only
	"getpmsg":          unchosen, // amd64 only
	"listns":           unchosen,
	"migrate_pages":    unchosen,
	"move_pages":       unchosen,
	"putpmsg":          unchosen, // amd64 only
	"query_module":     unchosen, // amd64 only
	"rseq_slice_yield": unchosen,
	"security":         unchosen, // amd64 only
	"sysfs":            unchosen, // amd64 only
	"tuxcall":          unchosen, // amd64 only
	"uprobe":           unchosen, // amd64 only
	"ustat":            unchosen, // amd64 only
	"vserver":          unchosen, // amd64 only
}

// refuseWhenNamed lists calls that have no number in the tables yet and are
// refused from the day they get one: the table check accepts no other class
// for them. A call named fchroot would be to chroot what fchdir is to chdir,
// a root change, whichever kernel brings it.
var refuseWhenNamed = []string{
	"fchroot",
}

// sortedKeys returns the keys of m in order, so that what is derived from a
// map does not depend on the order of its iteration.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// action returns what a profile answers for a call with this mark. For an
// argued call the answer is its rule's and ok is false.
func (m mark) action(profile string) (act action, ok bool) {
	switch m {
	case allowed:
		return actAllow, true
	case refused:
		return actEPERM, true
	case absent:
		return actENOSYS, true
	case unchosen:
		if profile == profileCompat {
			return actAllow, true
		}
		return actENOSYS, true
	}
	return 0, false
}

// checkTable holds a table and its rules to the tables of numbers of both
// architectures.
func checkTable(marks map[string]mark, rules []argRule) error {
	return checkAgainst(marks, rules, arches(), refuseWhenNamed)
}

// checkAgainst is checkTable for the given tables of numbers: every call of
// an architecture has a mark, every marked call exists on one of them, the
// argued calls are exactly those that have a rule, and every rule is well
// formed. The error names the first call, in name order, that breaks this.
func checkAgainst(marks map[string]mark, rules []argRule, tables []arch, awaited []string) error {
	known := map[string]bool{}
	for _, a := range tables {
		for _, c := range a.numbers {
			known[c.name] = true
		}
	}
	for _, name := range sortedKeys(known) {
		if _, ok := marks[name]; !ok {
			return fmt.Errorf("seccomp: the system call %q has a number and no class: give it one in the table before any profile is built", name)
		}
	}
	ruled := map[string]bool{}
	for _, r := range rules {
		if ruled[r.call] {
			return fmt.Errorf("seccomp: two argument rules for %q", r.call)
		}
		ruled[r.call] = true
		if marks[r.call] != argued {
			return fmt.Errorf("seccomp: an argument rule for %q, which the table does not leave to a rule", r.call)
		}
		if err := r.check(); err != nil {
			return err
		}
	}
	for _, name := range sortedKeys(marks) {
		m := marks[name]
		switch {
		case m < allowed || m > unchosen:
			return fmt.Errorf("seccomp: the table gives %q a class that does not exist (%d)", name, m)
		case !known[name]:
			return fmt.Errorf("seccomp: the table classifies %q, which is not a system call of amd64 or arm64: an unknown name is an error, not an entry without effect", name)
		case m == argued && !ruled[name]:
			return fmt.Errorf("seccomp: the table leaves %q to an argument rule and there is none", name)
		}
	}
	for _, name := range awaited {
		if known[name] && marks[name] != refused {
			return fmt.Errorf("seccomp: %q now has a number and must be refused", name)
		}
	}
	return nil
}

// check refuses a rule that the assembler and the configuration writer were
// not written for.
func (r argRule) check() error {
	bad := func(what string) error {
		return fmt.Errorf("seccomp: the argument rule for %q %s", r.call, what)
	}
	const lastArg = 5
	switch {
	case r.arg < 0 || r.arg > lastArg:
		return bad("compares an argument a system call does not have")
	case r.pointer != noPointer && (r.pointer < 0 || r.pointer > lastArg || r.pointer == r.arg):
		return bad("names a pointer argument that is not another argument of the call")
	case len(r.values) == 0:
		return bad("compares with nothing")
	case r.anyBit && (len(r.values) != 1 || r.values[0] == 0):
		return bad("must test the bits of exactly one mask that is not zero")
	case r.match == r.other:
		return bad("gives the same answer whether it matches or not")
	}
	seen := map[uint32]bool{}
	for _, v := range r.values {
		if seen[v] {
			return bad(fmt.Sprintf("lists the value %#x twice", v))
		}
		seen[v] = true
	}
	return nil
}
