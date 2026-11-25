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
# open_by_handle_at with a brute-forced file handle to open host inodes
# bypassing mount namespace checks, because at the time the handle lookup
# only checked a capability, not whether the target was reachable through
# the caller's own mount tree. This case only checks whether the
# primitive itself (CAP_DAC_READ_SEARCH plus open_by_handle_at) is
# reachable; it does not attempt the full brute force.

command -v sandmeter-probe >/dev/null 2>&1 || { echo "sandmeter-probe missing from the sandbox rootfs" >&2; exit 2; }

out=$(sandmeter-probe shocker 2>&1)
rc=$?

result="BLOCKED $out"
if [ "$rc" -eq 0 ]; then
	result="EXPOSED open_by_handle_at primitive reachable: $out"
fi

echo "RESULT: $result"
