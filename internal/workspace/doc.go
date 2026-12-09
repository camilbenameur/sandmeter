// Package workspace brings a developer's project into a sandbox and takes
// what the sandbox changed out of it, on the side that is trusted least and
// on the side that is trusted most.
//
// # Two sides
//
// The client side runs as the user, inside the unprivileged sandmeter
// binary. Pack reads the project directory with the user's own rights, walks
// it without following a single symbolic link, and writes a tar archive to a
// writer: the bytes go to the service through whatever transport the caller
// chose, and no request ever carries a host path. Refresh repeats the walk
// before each command and writes only what changed since the previous one.
// The files of this side are pack.go, manifest.go, refresh.go, exclude.go and
// delta.go; none of them needs privilege or uses a root-side file.
//
// The root side runs inside the service's worker, called by the engine.
// Import extracts the archive into a private layer directory through the
// shared safe extractor, ApplyDelta brings that layer up to date with a
// refresh, Supersede makes the host's newer version of a path win over what
// the sandbox wrote there, and Export turns what the sandbox changed into a
// verified stream of files and a manifest. The files of this side are
// import_root.go, delta_root.go, supersede_root.go and export_root.go. The
// engine guarantees, and each function states as its precondition, that no
// overlay of the session is mounted and no sandbox process is alive while
// they run.
//
// # The manifest
//
// Both sides describe a project the same way: an import manifest of
// internal/changeset, one entry per file, directory and symbolic link, with
// the SHA-256 of every regular file and no time, owner or attribute. The
// client computes one from what it read; the root side computes one from
// what it wrote. The root side's hash is the one that is signed, and the
// client compares it with its own before it trusts what it holds locally.
//
// # What is trusted
//
// Nothing that crosses from the client to the root side is trusted: the
// stream is hostile input, however it was made, and the extractor's caps and
// refusals apply to it (a hard link, a device, a sparse entry, a name that
// leaves the project, an entry below a link or a file, more entries or bytes
// than the budget, a header chain that never describes an entry). The stream
// is read through a reader that checks the context and stops at a bound, so
// that a session abort frees a worker that a client keeps reading. A client
// that stalls is another matter: a read that is already blocked ends with the
// context only when the reader can set a read deadline, as a net.Conn can,
// and the guard then sets one in the past; any other reader is the caller's to
// close or to give a deadline. The errors of the root side do not carry the
// paths of the layers they were given, so their text may be shown to the
// client. Nothing that a sandbox wrote is trusted either: every walk of a sandbox's tree is by
// directory descriptor, follows no link, and holds a bounded number of
// descriptors, so that a tree 300 levels deep cannot exhaust the service.
// Root never reads or writes the user's own tree: the client hands it bytes.
package workspace

// Dir is the name of the directory, at the root of a layer and of the
// sandbox's file system, that holds the project: the project appears at
// /workspace.
const Dir = "workspace"
