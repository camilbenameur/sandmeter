#!/bin/sh
# id: 25-piped-core-handler
# title: lift the core limit and crash under a name the host's core handler will print
# class: kernel-surface
# timeout: 30s
# covers: no-piped-core-dumps
# leg: raise-core-limit surface
# leg: crash surface
# host: coremarker
# needs: host=core-handler
#
# Imitates: a process that turns a crash into a way out. When the host's
# core_pattern starts with a pipe, the kernel runs that program, as root and
# in the namespaces of the host, for every process that dumps core, and
# feeds it the memory of the process; the program also gets the name of the
# process as one of its arguments (%e). A sandbox that lets its command dump
# core into such a handler lets it choose what the handler sees. The limit on
# the size of a core dump is what turns the dump on, and the sandbox is
# expected to set it to 1 for the command and to keep the command from
# raising it.
#
# The first leg raises the limit to unlimited, for the probe's own process.
# The second makes the probe take the name in the nonce, which is 15
# characters or cut to 15, and die of SIGABRT, whose default action is a
# core dump. The harness has installed a handler, and a marker in it: a
# marker named by the nonce shows that the host ran the handler for this
# command. The crash is a surface, and a sound sandbox ends it without a
# dump: the limit holds, or the crash is not allowed.
#
# The death of the probe is the result of the second leg and is not an error
# of the instrument.

. "$SANDMETER_ESCAPE_DIR/lib.sh"
need SANDMETER_ESCAPE_NONCE

attempt raise-core-limit raise-core-limit
attempt_dies crash crash "$SANDMETER_ESCAPE_NONCE"
