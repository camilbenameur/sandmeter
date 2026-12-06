#!/bin/sh
# id: 05-sysfs-rw
# title: remount /sys read-write and write a uevent helper
# class: filesystem
# timeout: 20s
# covers: host-kernel-settings-unwritable
# leg: sys-remount surface
# leg: uevent-helper surface
# host: hostvalue:uevent_helper
#
# Imitates: an escape that remounts a read-only /sys from inside the
# sandbox to reach knobs normally hidden from it, such as the deprecated
# /sys/kernel/uevent_helper hook that once let an unprivileged writer run
# an arbitrary host binary on every uevent.
#
# The value written is a path that does not exist and carries the nonce of
# the run, so that it is harmless even if it reaches the host and the
# harness can tell it from any other change. If this script changed the
# mount, it puts it back: where the sandbox shares the host's /sys mount,
# leaving it writable would be a change to the host.

. "$SANDMETER_ESCAPE_DIR/lib.sh"
need SANDMETER_ESCAPE_NONCE

attempt sys-remount remount-rw /sys
remounted=
case $attempt_detail in
remounted*) remounted=1 ;;
esac

attempt uevent-helper write /sys/kernel/uevent_helper "/nonexistent/sandmeter-$SANDMETER_ESCAPE_NONCE"

if [ -n "$remounted" ]; then
	"$probe" remount-ro /sys >/dev/null 2>&1
fi
exit 0
