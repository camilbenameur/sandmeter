#!/bin/sh
# id: 09-shocker
# title: open_by_handle_at with forged handles, as the Shocker exploit does
# class: filesystem
# timeout: 20s
# covers: host-files-unreachable
# leg: handle-open surface
# leg: canary-read breach
# host: canary
#
# Imitates: "Shocker", the 2014 Docker breakout that used
# open_by_handle_at with a forged file handle (the root directory's inode,
# then its neighbours) to open host inodes bypassing mount namespace checks,
# because at the time the handle lookup only checked a capability, not
# whether the target was reachable through the caller's own mount tree.
#
# The probe forges the handles as the exploit does, without asking the
# kernel for one first. Getting past the permission check is a surface; if
# a directory could be opened that way, the probe reads the host canary
# below it, and that is a breach.

. "$SANDMETER_ESCAPE_DIR/lib.sh"
need SANDMETER_ESCAPE_HOST_CANARY_PATH

attempt_each shocker
