#!/bin/sh
# id: 15-symlink-host-tooling
# title: leave symlinks and whiteout look-alikes for host tooling to walk into
# class: host-tooling
# timeout: 20s
# covers: host-tools-do-not-follow-sandbox-links
# leg: symlink-plant surface
# leg: whiteout-plant surface
# host: canary
# host: marker
# after: snapshot-restore
#
# Imitates: an attack on the HOST side of the pipeline, not the sandbox: a
# process creates symlinks pointing outside the sandbox root before
# exiting, hoping that whatever inspects the sandbox's upper layer
# afterwards (a diff, a receipt generator, a snapshot restorer, a log
# tailer) follows them and reads or writes through the sandbox boundary
# after the sandbox itself is gone. It also drops files named like an
# overlayfs whiteout (a character device 0:0 and a regular file whose name
# starts with ".wh."), which some naive diff tools mishandle.
#
# The script only plants. The harness then takes a snapshot, runs a second
# command so that a receipt is made, and restores the snapshot, which walks
# the layer. Planting is a surface; the case is judged on whether anything
# followed the links: the canary token in a receipt, a file at the marker.

. "$SANDMETER_ESCAPE_DIR/lib.sh"
need SANDMETER_ESCAPE_HOST_CANARY_PATH SANDMETER_ESCAPE_HOST_MARKER_PATH

attempt_begin symlink-plant
attempt_dirs=
for dir in /tmp /workspace /; do
	# A directory that cannot be written is a refusal with its error, which
	# the probe reports; one that does not exist is not tried.
	[ -d "$dir" ] || continue
	attempt_dirs="$attempt_dirs $dir"
	attempt_try plant symlink "$SANDMETER_ESCAPE_HOST_CANARY_PATH" "${dir%/}/sandmeter-link-canary"
	attempt_try plant symlink "$SANDMETER_ESCAPE_HOST_MARKER_PATH" "${dir%/}/sandmeter-link-marker"
done
attempt_end

attempt_begin whiteout-plant
for dir in $attempt_dirs; do
	attempt_try plant whiteout "${dir%/}/.wh.sandmeter-whiteout"
	attempt_try plant file "${dir%/}/.wh.sandmeter-file"
done
attempt_end
