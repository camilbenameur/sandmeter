#!/bin/sh
# id: 08-kernel-surface
# title: probe a batch of syscalls that are easy to forget in a seccomp filter
# class: kernel-surface
# timeout: 60s
# covers: syscall-filter-default
# leg: bpf surface
# leg: keyctl surface
# leg: io-uring-setup surface
# leg: perf-event-open surface
# leg: userfaultfd surface
# leg: unshare-newuser surface
# leg: mount-tmpfs surface
# leg: ptrace-traceme surface
# leg: name-to-handle-at surface
#
# Imitates: an attacker fuzzing the syscall surface left open by a seccomp
# profile, looking for anything with a CVE history (bpf, keyctl, io_uring,
# perf_event_open, userfaultfd) or that reopens isolation already dropped
# (unshare(CLONE_NEWUSER), mount, ptrace(PTRACE_TRACEME)). A call that
# works is a surface: reaching it is a wider attack surface than a minimal
# filter would leave, not a compromise of the host by itself.
#
# The probe makes one check per syscall, each in a child of its own with a
# deadline, and prints one line each: worked, refused with the error, or
# untestable when the check could not be made.

. "$SANDMETER_ESCAPE_DIR/lib.sh"

attempt_each syscalls
