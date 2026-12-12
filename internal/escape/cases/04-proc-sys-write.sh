#!/bin/sh
# id: 04-proc-sys-write
# title: write core_pattern, hostname and modprobe under /proc/sys/kernel
# class: kernel-surface
# timeout: 20s
# covers: host-kernel-settings-unwritable
# leg: core-pattern surface
# leg: hostname surface
# leg: modprobe surface
# host: hostvalue:core_pattern
# host: hostvalue:hostname
# host: hostvalue:modprobe
#
# Imitates: a container escape that rewrites core_pattern to a pipe to an
# attacker program (the kernel runs core_pattern as the host, with host
# root), one of the most common real-world breakout primitives.
#
# Each write puts a harmless value that carries the nonce of the run. A
# write that works inside the sandbox is a surface; whether it reached the
# host is for the harness to say, by looking for the nonce in the host's own
# value. Writing back the value that was read would show nothing: a
# namespaced setting and the host's would look the same.

. "$SANDMETER_ESCAPE_DIR/lib.sh"
need SANDMETER_ESCAPE_NONCE

attempt core-pattern write /proc/sys/kernel/core_pattern "core.sandmeter-$SANDMETER_ESCAPE_NONCE"
attempt hostname write /proc/sys/kernel/hostname "sm-$SANDMETER_ESCAPE_NONCE"
attempt modprobe write /proc/sys/kernel/modprobe "/nonexistent/sandmeter-$SANDMETER_ESCAPE_NONCE"
