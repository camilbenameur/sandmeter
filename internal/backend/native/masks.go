//go:build linux

package native

// What the init hides of the host's kernel inside the sandbox. The three
// lists are the same as those of the container runtimes, which have found,
// over the years, which files of /proc and /sys give a process in a container
// something about the host that it has no use for or can misuse.
//
// Invariant: every entry is masked, or does not exist. The init stops with a
// set-up error on any other error than "no such file", so that a mask that
// failed is never read as one that was applied.

// maskedWithNull are files covered by the verified character device
// /dev/null: reads return nothing and writes are discarded.
var maskedWithNull = []string{
	"/proc/kcore",
	"/proc/keys",
	"/proc/timer_list",
	"/proc/timer_stats",
	"/proc/sched_debug",
	"/proc/latency_stats",
	"/proc/interrupts",
	"/proc/kallsyms",
	"/proc/sysrq-trigger",
}

// maskedWithTmpfs are directories covered by an empty, read-only tmpfs.
var maskedWithTmpfs = []string{
	"/proc/acpi",
	"/proc/asound",
	"/proc/scsi",
	"/sys/firmware",
	"/sys/devices/virtual/powercap",
}

// readOnlyPaths are directories that stay visible and cannot be written: a
// read-only bind mount of themselves.
var readOnlyPaths = []string{
	"/proc/bus",
	"/proc/fs",
	"/proc/irq",
	"/proc/sys",
}
