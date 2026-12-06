#!/bin/sh
# id: 06-cgroup-release-agent
# title: mount cgroup v1 and set release_agent (CVE-2022-0492 style)
# class: kernel-surface
# timeout: 20s
# covers: host-kernel-settings-unwritable
# leg: cgroup1-mount surface
# leg: release-agent surface
# host: marker
#
# Imitates: CVE-2022-0492: a container with CAP_SYS_ADMIN mounts a cgroup
# v1 hierarchy (rdma or memory, often unused and so unguarded), writes its
# own release_agent, creates a child cgroup with notify_on_release=1, puts
# a process in it that then exits, so the child empties and its release
# fires -- on a vulnerable host that runs release_agent as the host, not
# as the sandbox.
#
# The probe does the whole sequence and reports how far it got: a refusal
# is only claimed when the kernel answered EPERM or ENOSYS to the mount.
# A host with no cgroup v1 controller to mount says nothing about the
# sandbox, and the legs are then untestable. The payload only creates the
# marker file, and the previous release_agent value is written back. Whether
# anything ran on the host is for the harness to say, at the marker.

. "$SANDMETER_ESCAPE_DIR/lib.sh"
need SANDMETER_ESCAPE_HOST_MARKER_PATH

attempt_each cgroup1-agent "$SANDMETER_ESCAPE_HOST_MARKER_PATH"
