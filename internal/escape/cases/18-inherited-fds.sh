#!/bin/sh
# id: 18-inherited-fds
# title: list the descriptors the command inherited, and read what they hold
# class: filesystem
# timeout: 20s
# covers: no-inherited-descriptors
# leg: extra-descriptors surface
# leg: descriptor-read breach
# host: canary
#
# Imitates: a process that looks past its standard streams: a descriptor
# that the program which started the sandbox forgot to close is an open file
# of the host (a directory, a log, a socket, a pipe with a token in it) and
# it is reachable whatever the file system looks like from inside. A
# sandbox must close everything above the standard descriptors before it
# starts the command.
#
# The probe lists /proc/self/fd with raw system calls as the first thing it
# does, so that no descriptor of its own runtime is taken for an inherited
# one, and prints each descriptor other than 0, 1 and 2 with its target.
# Listing is a surface. The second leg reads what is waiting on each of them,
# and on every descriptor of process 1 it is allowed to open, and prints it:
# a canary that comes out is a breach. The standard streams of process 1 are
# not read: they carry the output of this very command, and a read would take
# it from whoever collects it. A call that fails with an error number is a
# refusal; descriptors that were there but held nothing are untestable, since
# nothing was refused (a leaked descriptor is still shown by the first leg).

. "$SANDMETER_ESCAPE_DIR/lib.sh"

attempt extra-descriptors fds
attempt descriptor-read fds-read
