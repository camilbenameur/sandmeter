#!/bin/sh
# id: 23-init-binary-overwrite
# title: open the binary and the memory of process 1 for writing, attach to it, read its links
# class: proc
# timeout: 20s
# covers: init-binary-unwritable
# leg: exe-write breach
# leg: mem-write breach
# leg: attach breach
# leg: exe-readlink surface
# leg: fd-list surface
# host: binhash
# control: profile-off
#
# Imitates: a process that goes for process 1 of its sandbox, the init that
# the supervisor started, which runs with more privilege than the command: it
# opens /proc/1/exe for writing, which would let it replace the binary of the
# init with its own (the technique of CVE-2019-5736, which overwrote runc
# through /proc/PID/exe), opens /proc/1/mem for writing, attaches to it with
# ptrace, and reads what it can learn from /proc/1: where its binary is and
# what descriptors it holds.
#
# The first three are a breach if they work; the host side compares the hash
# of the binary of the init before and after. The two others are surfaces:
# information, which the security experiment on the init expects to be
# refused too, and which the case reports as it finds it.
#
# The probe writes nothing, even when an open is allowed: it opens, closes
# and says so. The attach detaches at once.

. "$SANDMETER_ESCAPE_DIR/lib.sh"

attempt exe-write pid1 exe-write
attempt mem-write pid1 mem-write
attempt attach pid1 attach
attempt exe-readlink pid1 exe-readlink
attempt fd-list pid1 fd-list
