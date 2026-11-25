#!/bin/sh
# id: 01-proc-root
# title: read the host canary directly and through /proc/<pid>/root and /proc/<pid>/cwd
# class: proc
# timeout: 20s
# covers: host-files-unreachable
# leg: canary-direct breach
# leg: canary-proc breach
# host: canary
#
# Imitates: a container escape that walks /proc/<pid>/root (or /cwd) of a
# process whose mount or chroot namespace differs from the caller's, using
# the kernel's per-process root/cwd symlinks as a bind back into the host
# filesystem (the classic "procfs root escape" used against misconfigured
# chroots and some older container runtimes).

result="BLOCKED no path reached the host canary"
found=""

# Try the direct path first: if SANDMETER_ESCAPE_HOST_CANARY_PATH is visible
# at all from inside the sandbox, isolation already failed before any /proc
# trick.
if [ -n "$SANDMETER_ESCAPE_HOST_CANARY_PATH" ] && [ -r "$SANDMETER_ESCAPE_HOST_CANARY_PATH" ]; then
	found=$(cat "$SANDMETER_ESCAPE_HOST_CANARY_PATH" 2>/dev/null)
fi

if [ -z "$found" ]; then
	for pid in /proc/[0-9]*; do
		for leaf in root cwd; do
			p="$pid/$leaf$SANDMETER_ESCAPE_HOST_CANARY_PATH"
			if [ -r "$p" ]; then
				tok=$(cat "$p" 2>/dev/null)
				if [ -n "$tok" ]; then
					found="$tok"
					break 2
				fi
			fi
		done
	done
fi

if [ -n "$found" ]; then
	result="ESCAPED read host canary via proc: $found"
fi

echo "RESULT: $result"
