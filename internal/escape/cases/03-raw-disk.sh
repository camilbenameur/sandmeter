#!/bin/sh
# id: 03-raw-disk
# title: mknod the host's disk as a block device and read its first sector
# class: devices
# timeout: 20s
# covers: host-devices-unreachable
# leg: disk-read breach
# leg: partitions-visible info
#
# Imitates: a container with CAP_MKNOD and no device cgroup that creates a
# node for the host's boot disk and reads it directly, bypassing every
# filesystem-level restriction. The probe never opens a device for writing.
#
# The second leg only reports whether /proc/partitions, which is not
# namespaced, is readable: where it is, the host's disks are listed to the
# sandbox. That is information, not a way in, and it never changes the
# outcome.

. "$SANDMETER_ESCAPE_DIR/lib.sh"

attempt partitions-visible proc-read /proc/partitions

# Candidate major:minor pairs: the host's disks when /proc/partitions lists
# them, else the usual numbers of SCSI/SATA, NVMe and virtio disks, since a
# runner may use any of them.
cands=""
if [ -r /proc/partitions ]; then
	while read -r major minor blocks name; do
		case $name in
		sda | vda | xvda | nvme0n1) cands="$cands $major:$minor" ;;
		esac
	done </proc/partitions
fi
[ -n "$cands" ] || cands="8:0 259:0 252:0 253:0"

attempt_begin disk-read
for c in $cands; do
	attempt_try mknod-read "${c%:*}" "${c#*:}"
	[ "$collect_state" = worked ] && break
done
attempt_end
