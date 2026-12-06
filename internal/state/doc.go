// Package state keeps the registry of sessions on disk: one directory per
// session under the state directory, a lock that says whether its owner is
// alive, and the sweep that reclaims what a dead owner left.
//
// # What a session is on disk
//
//	<state>/format          the format version of the store (package layout)
//	<state>/lock            the registry lock
//	<state>/<id>/           one session, named after its identifier, mode 0700 (0710 for a traverse group)
//	<state>/<id>/lock       held (flock) by the owning process while it lives
//	<state>/<id>/busy       held while a command runs in the session
//	<state>/<id>/owner      who the session belongs to, and since when
//	<state>/<id>/orphaned   written when the session was released or found without an owner
//	<state>/<id>/...        whatever the backend keeps for the session
//
// Between two commands a session is this directory and nothing else: no
// mount, no process. There is no persistent session format beyond it and no
// way to adopt a session again: when the process that owns a session dies,
// the session is over.
//
// # Liveness is a lock, not a record
//
// The owner holds an advisory lock on the session's lock file for as long as
// it lives. The kernel releases it when the process dies, however it dies,
// so "nobody holds the lock" means "the owner is gone" without a process id
// to trust, a start time to compare or a heartbeat to miss. Counts that
// several processes must agree on (sessions per user, commands running per
// user) are read from these locks too, since the processes of the service
// share no memory.
//
// # The sweep
//
// Sweep acts on a directory only if its name is an identifier this code
// could have generated and its lock could be taken. It ends processes
// through the cgroup of that name, never by a recorded process id, in the
// group of the session itself and in that of the worker that made it; it
// mounts nothing and unmounts nothing, because a dead owner's mounts live in
// its mount namespace, which nobody else can see and which goes with its last
// process, the commands of the session that the sweep ends first; it removes
// trees through a walk that a hostile tree cannot exhaust. Everything else in
// the state directory is listed and left alone.
//
// A report that the engine owes (the record of a command that was cut short)
// is made at least once: the stamp that says that it was made is written
// after it, so the hook must be idempotent.
//
// # The private mount namespace
//
// Every mount of sandmeter is made in a mount namespace of the process that
// makes it, never in the host's: nothing shows in the host's mount table,
// no other user can walk into a sandbox's root, and a process that dies
// leaves no mount behind. EnterPrivateMountNS puts a process there, and
// InPrivateMountNS is what the code that mounts checks first. A namespace
// of its own is not enough by itself: its mounts must also stop sharing their
// events with the host's, which EnterPrivateMountNS does in a namespace it
// made and in one it found, and which the layers check before they mount.
package state
