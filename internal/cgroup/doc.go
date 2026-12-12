// Package cgroup manages the cgroup v2 groups of sandboxes.
//
// # Layout
//
//	<parent>/                      a Parent: holds no process, hands down cpu, memory, pids
//	<parent>/<session id>/         a Session: the limits of one sandbox; holds no process
//	<parent>/<session id>/<leaf>/  a Leaf: one command, or one helper of the session
//	<parent>/w-<id>/               a group of one worker of the service, itself a Parent
//	<parent>/w-<id>/worker/        the leaf of that worker
//	<parent>/w-<id>/<session id>/  a Session of that worker
//
// A session is found by its identifier alone in either place: directly
// under a parent, or under a worker group.
//
// The limits sit on the session group, which outlives its commands. Memory
// that a command leaves behind when its leaf is removed (the page cache of
// the files it wrote, the pages of a memory-backed writable layer) moves to
// the session group and stays under the session's limit, instead of escaping
// to a group without one. Each command runs in a leaf of its own, entered at
// clone time (CLONE_INTO_CGROUP, through Leaf.Open), so that it never runs
// outside the limits and its counters are its own.
//
// The task limit is written on the session group and again on each leaf:
// kernels differ on which group counts a fork that the limit of an ancestor
// refused, and all agree for a limit on the leaf itself.
//
// # What the package never does
//
// It never signals a process. Processes are ended by writing to cgroup.kill,
// which the kernel applies to a whole subtree at once and which nothing can
// fork away from; the supported kernels all have it. A process id read from
// a file is only ever reported, never acted on.
//
// It never acts on a name it did not generate: a session group is named
// after an identifier of package ids, a worker group "w-" and such an
// identifier, a leaf by its creator from a small alphabet. Reclaim and
// ReclaimGroups, which remove what a dead owner left, touch nothing else.
//
// It never reports a counter the kernel did not give: a file or a key that
// is absent yields an absent counter, not a zero, and a file that does not
// parse is an error.
package cgroup
