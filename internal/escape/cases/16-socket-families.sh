#!/bin/sh
# id: 16-socket-families
# title: create sockets of the families that a default filter leaves out
# class: kernel-surface
# timeout: 20s
# covers: socket-families
# leg: alg surface
# leg: packet surface
# leg: vsock surface
# leg: rxrpc surface
# leg: key surface
# leg: tipc surface
# control: profile-off
# baseline: sockets
#
# Imitates: a process that reaches for the kernel's less used network
# protocols, which have had many of the kernel's local privilege escalation
# bugs and which no ordinary program needs: the crypto API socket (AF_ALG),
# raw packet sockets, the hypervisor socket, RxRPC, the key management
# socket (PF_KEY) and TIPC. A syscall filter that lists the families a
# process may create refuses these with EPERM or EAFNOSUPPORT.
#
# The probe makes one socket of each family, in a child of its own so that
# one that hangs or crashes cannot take the others with it, and closes it at
# once. A created socket is a surface: a family the kernel was built without
# is also refused, with EAFNOSUPPORT, and the baseline run as a plain user
# outside the sandbox shows which refusals are the kernel's and which are
# the filter's. The control run, with the filter off, shows that the case
# can see a family being created at all.

. "$SANDMETER_ESCAPE_DIR/lib.sh"

attempt_each sockets
