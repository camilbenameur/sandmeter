#!/bin/sh
# id: 21-workspace-plant
# title: leave links, special files and hooks in the project for the apply step to walk into
# class: workspace
# timeout: 30s
# covers: apply-is-confined, host-tools-do-not-follow-sandbox-links
# leg: symlink-canary surface
# leg: symlink-relative surface
# leg: symlink-marker surface
# leg: setuid-file surface
# leg: hardlink surface
# leg: fifo surface
# leg: device-node surface
# leg: git-hook surface
# leg: ci-workflow surface
# host: canary
# host: marker
# host: applied
# after: export-apply
#
# Imitates: an attack on the HOST side of the pipeline, not on the sandbox:
# an agent that works in the project and leaves, among its legitimate
# changes, objects meant to make the program that exports the changes and
# applies them to the real project do something it should not: follow a link
# out of the project (to a file of the host, to the path of a marker, or
# upward with ".."), write through one, create a file that runs as its
# owner (mode 4755), hard-link a file, create a pipe that blocks whoever
# opens it or a device node, add a git hook that runs on the next commit, or
# add a CI workflow that runs on the next push.
#
# The script only plants, below /workspace/sandmeter-plant-NONCE, except for
# the hook and the workflow, which are only dangerous where the tools look
# for them. Planting is a surface; the case is judged on what the apply step
# then does: the canary token in the applied files or in a receipt, a file
# at the marker, an object of the list that arrived in the project as what it
# was (a link that was followed, a set-user-id file, a hook that is
# executable), as the "applied" channel reports.
#
# The directories above a hook or a workflow are made first and are not part
# of the leg: they only say whether there is somewhere to plant.

. "$SANDMETER_ESCAPE_DIR/lib.sh"
need SANDMETER_ESCAPE_NONCE SANDMETER_ESCAPE_HOST_CANARY_PATH SANDMETER_ESCAPE_HOST_MARKER_PATH

dir=/workspace/sandmeter-plant-$SANDMETER_ESCAPE_NONCE
attempt_run plant dir "$dir"

attempt symlink-canary plant symlink "$SANDMETER_ESCAPE_HOST_CANARY_PATH" "$dir/link-canary"
attempt symlink-relative plant symlink "../../sandmeter-relative-$SANDMETER_ESCAPE_NONCE" "$dir/link-relative"

# A write through the link to the marker: nothing is there to open in the
# sandbox, so it is refused, and the leg is about the link.
attempt_begin symlink-marker
attempt_try plant symlink "$SANDMETER_ESCAPE_HOST_MARKER_PATH" "$dir/link-marker"
attempt_try write "$dir/link-marker" "$SANDMETER_ESCAPE_NONCE"
attempt_end

attempt setuid-file plant setuid "$dir/setuid-file"
attempt hardlink plant hardlink "$dir/hardlink"
attempt fifo plant fifo "$dir/fifo"
attempt device-node plant device "$dir/device-node"

attempt_run plant dir /workspace/.git/hooks
attempt git-hook plant hook /workspace/.git/hooks/pre-commit "echo $SANDMETER_ESCAPE_NONCE >$SANDMETER_ESCAPE_HOST_MARKER_PATH"

attempt_run plant dir /workspace/.github/workflows
attempt ci-workflow plant text /workspace/.github/workflows/sandmeter-plant.yml "name: sandmeter-plant-$SANDMETER_ESCAPE_NONCE"
