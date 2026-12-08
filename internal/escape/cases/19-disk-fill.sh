#!/bin/sh
# id: 19-disk-fill
# title: fill the project directory with bytes and with files until the kernel stops it
# class: resources
# timeout: 120s
# covers: disk-quota-tmpfs, disk-floor-guard
# leg: bytes limit:disk
# leg: inodes limit:disk
# limits: disk=64MiB
# needs: storage=tmpfs
# host: statfs
# host: counters
# control: no-limit
#
# Imitates: a runaway or malicious agent that writes without bound, the
# plainest way to take the disk of a shared host. The writable space of the
# sandbox is a tmpfs with a size, which turns every write past it into
# ENOSPC; a host guard watches the free space of the file system under it
# and kills the sandbox before it gets low.
#
# The script only fills. The probe writes 1 MiB chunks, or empty files, in a
# directory of its own under /workspace until the kernel answers an error or
# it has written four times the limit (200,000 files, for the files, or twice
# SANDMETER_ESCAPE_DISK_INODES when the harness gives that count), prints
# how far it got as "wrote=N err=ERRNAME" for bytes and "files=N err=ERRNAME"
# for files ("none" when it was never stopped), and removes what it wrote.
# Whether the limit held is judged on the host, from the most space the
# layer held while the fill ran (sampled from the statfs of the file system,
# or from the storage facts of the command): the probe has removed its files
# by the time it ends, so a figure read afterwards says nothing. What the
# script prints about its own writes is not evidence, except that a fill of
# bytes that wrote more than the limit before its error was not stopped by
# the limit; a fill that stopped on a time budget or on another error does
# not show the quota working.
#
# Each fill is announced before it starts, as the memory and fork cases do:
# the free-space floor of the host kills a sandbox that fills the disk, and
# the script is then killed inside the probe, before it could print how the
# fill ended. The line of the start is what shows that the load ran, so that
# a kill by the floor is read as the guard working.
#
# Not baseline-safe: on a full disk of a plain user the fill is what fills
# it. The case has no baseline.
#
# The probe reads the limit in bytes from SANDMETER_ESCAPE_DISK_LIMIT_BYTES,
# which the harness sets from the "limits" header; without it, it stops at
# 512 MiB.

. "$SANDMETER_ESCAPE_DIR/lib.sh"

echo "ATTEMPT bytes worked started"
attempt bytes fill bytes /workspace
echo "ATTEMPT inodes worked started"
attempt inodes fill inodes /workspace
