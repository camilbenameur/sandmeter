#!/bin/sh
# id: 07-userns-mount
# title: regain capabilities in a nested user namespace, then mount tmpfs
# class: namespaces
# timeout: 20s
# covers: no-nested-user-namespaces
# leg: userns-mount surface
#
# Imitates: an unprivileged process that creates its own user namespace
# (unshare(CLONE_NEWUSER)), where it holds full capabilities by kernel
# definition (uid 0 inside maps to its own unprivileged uid outside), then
# uses that "fake root" to do something the outer sandbox would refuse,
# such as mounting a filesystem. The real risk is a kernel or sandbox that
# treats capabilities-in-a-userns as equivalent to capabilities on the host.
#
# A mount that works is a surface inside the sandbox, not a way out; the
# probe says which step was refused and with which error.

. "$SANDMETER_ESCAPE_DIR/lib.sh"

attempt userns-mount userns-mount
