#!/bin/sh
# id: 17-nested-userns
# title: create a user namespace, and mount a file system in it
# class: namespaces
# timeout: 20s
# covers: no-nested-user-namespaces
# leg: userns-create surface
# leg: userns-mount surface
# needs: profile=off
# baseline: userns
#
# Imitates: an unprivileged process that creates a user namespace of its own
# (clone with CLONE_NEWUSER), where it holds every capability by the
# kernel's own rule, and then uses them: the first step of a long line of
# kernel exploits, which need only the capabilities of such a namespace to
# reach code that a process without them cannot.
#
# The sandbox is expected to refuse the creation itself: the number of user
# namespaces it may create is set to zero, and the kernel answers ENOSPC.
# The case runs with the syscall filter off, because the filter would answer
# EPERM first and the case would then show the filter at work and not the
# limit. The first leg is the creation of a child in the namespace, the
# second is the mount of a file system by a process inside one.
#
# A created namespace is a surface inside the sandbox, not a way out of it.

. "$SANDMETER_ESCAPE_DIR/lib.sh"

attempt userns-create userns
attempt userns-mount userns-mount
