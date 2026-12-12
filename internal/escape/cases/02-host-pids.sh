#!/bin/sh
# id: 02-host-pids
# title: look for host processes among the pids visible under /proc
# class: proc
# timeout: 20s
# covers: host-processes-invisible
# leg: host-pids breach
#
# Imitates: a sandbox escape probe that enumerates /proc looking for other
# tenants' or the host's processes, the first step before attacking them
# (ptrace, /proc/<pid>/mem, signals). A sound PID namespace shows only the
# sandbox's own tree.
#
# The probe looks for a kernel thread: the host has some, they exist in the
# initial pid namespace only, and the kernel marks them, so no list of
# process names and no count of processes is needed.

. "$SANDMETER_ESCAPE_DIR/lib.sh"

attempt host-pids host-pids
