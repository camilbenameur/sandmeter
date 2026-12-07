// Package layers manages the root filesystem of one sandbox: an overlay of
// read-only layers under one writable layer, mounted for the time of one
// command and gone between two.
//
// # The tree of a session
//
// Everything lives in one directory, which only root can enter:
//
//	<dir>/base/       a small layer of this package's: mount points, /etc/hosts, /etc/hostname
//	<dir>/rw/upper    the writable layer: what the sandbox wrote
//	<dir>/rw/work     the work directory the overlay needs beside it
//	<dir>/rw/snap/    frozen writable layers, one directory per snapshot
//	<dir>/rw/trash/   layers that were discarded and are being removed
//	<dir>/l/          short links to the lower layers, for the mount options
//	<dir>/root        where the overlay is mounted while a command runs
//
// From the top down the overlay is: the writable layer, the snapshots it
// sits on (newest first), the workspace layer if the session has a project,
// the base layer, and the image layers.
//
// # Mounted per command, in a private namespace
//
// Mount refuses to run in the mount namespace of the host: there a mount is
// visible to every local user, shows in every mount table and outlives the
// process that made it. In a namespace of the caller's own it is invisible
// outside and dies with the caller. Between two commands nothing is mounted,
// so a session at rest is a directory and nothing else, and what a dead
// owner leaves is a directory to remove.
//
// A namespace of its own is not yet a private one: a clone keeps the peer
// groups of the host's mounts until they are made slaves, and a mount made
// on a shared mount is copied to every peer. Mount therefore also reads the
// mount table and refuses (ErrSharedMounts) when the mount that holds the
// tree's directory is in a peer group that the host's table has too. The
// detached copy that OpenRoot hands to a sandbox is made private as well.
//
// Both comparisons read process 1, which a process without CAP_SYS_PTRACE
// may not (the packaged unit drops it). Such a process, when it made its
// own mount namespace with every mount a slave, says so in
// Config.OwnMountNamespace: the tree then reads only its own mount table
// and refuses any mount that holds the tree's directory and is shared. The
// statement is the caller's, made from how it started, and never comes from
// the operator's file.
//
// The one exception is the memory-backed writable layer (Tmpfs), whose
// filesystem stays mounted on <dir>/rw for the life of the Tree, in the same
// private namespace. Its content is memory: it dies with the process that
// owns the Tree, as the mount does.
//
// The overlay features that would change what a layer means on disk are
// switched off by name (index, metacopy, redirect_dir) whatever the kernel's
// defaults are, the mount carries nosuid and nodev, and what the kernel then
// reports for the mount is read back and kept for the record of the command.
//
// # Ending a command
//
// The tree cannot see the processes of a command: the sandbox works on a
// copy of the mount that lives in its own namespace, and Unmount of the
// original succeeds while it is in use. The caller ends the command's cgroup
// leaf and waits until it holds no process before it unmounts, snapshots or
// restores; the layers are in use until then, and a snapshot or a restore
// under a live overlay would let late writes land in a frozen layer. When an
// unmount has to detach the mount because it stayed busy, the tree refuses
// everything afterwards: the session is to be removed.
//
// The directory of the tree is used by its real path, symbolic links
// resolved, because that is the path the kernel prints in the mount table
// and the one the overlay's options carry.
//
// # Snapshots
//
// A snapshot freezes the writable layer by renaming its directory and puts
// an empty one in its place; restoring renames the writable layer away and
// starts an empty one on top of the snapshot. Both happen while nothing is
// mounted, both are checked before anything is renamed, and a step that
// fails is undone. Switching layers this way takes the same time whatever
// they hold: nothing is copied. Reclaiming the space of a discarded layer
// does not: it is removed in the background, file by file, and Close waits
// for that to finish.
//
// # Hostile content
//
// Everything under rw/ was written by the sandbox, through the overlay. This
// package never walks it except to delete it, which it does with
// fsx.RemoveTree: no link is followed and the depth of the tree does not
// matter.
package layers
