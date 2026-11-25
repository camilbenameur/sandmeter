// Package differ computes, from the host, what a session changed in the
// writable layer of its overlay: the diff that every command record signs.
//
// The directory it reads was written by the program in the sandbox, and so
// were the snapshot layers beneath it. Nothing here follows a link, blocks
// on what it finds, or fails because one entry is hard to read.
//
// There are two walkers. DiffUpper is the walker of the first receipt
// schema, kept as it was so that receipts of that schema keep being produced
// byte for byte until their writer is removed. Diff is the walker of schema
// v2, and the rest of this comment is about it.
//
// # How the tree is reached
//
// Diff opens the upper directory once and reaches everything else from
// there, one name at a time, relative to the descriptor of the directory
// that holds the name: openat and fstatat with a single path component,
// never a path that the kernel would resolve again. A name can therefore
// not lead out of the tree, whatever it is replaced with while the walk
// runs, and a path longer than PATH_MAX costs no more than a short one.
// Links are read, never followed. Only regular files are opened for their
// content, without blocking, and the descriptor is checked again before a
// byte is read.
//
// # How a change is labelled
//
// An entry says what overlayfs would show for the name once the upper layer
// is mounted over the lower ones, compared with what the lower layers show
// alone. While it descends, Diff keeps, for each lower layer, a descriptor
// of the same directory or the knowledge that the layer no longer shows
// through there. A name is asked of the lower layers from the top:
//
//   - a whiteout (a character device 0:0) answers "absent" and ends the
//     search;
//   - anything else answers "present, of this type" and ends the search;
//   - below a directory, a layer that holds a whiteout or a non-directory at
//     that name hides every layer beneath it, and so does a directory
//     marked trusted.overlay.opaque=y.
//
// The sandbox's layers are always mounted with metacopy=off and
// redirect_dir=nofollow and never with userxattr, so the whiteout device and
// that one attribute are the only marks overlayfs honours in them: there is
// no redirect and no metadata-only copy to interpret, and an attribute named
// user.overlay.* is an ordinary attribute that a program in the sandbox may
// set. The attribute-based whiteouts of recent kernels (a regular file
// marked trusted.overlay.whiteout) are not interpreted: an attribute of the
// trusted namespace needs CAP_SYS_ADMIN in the initial user namespace, which
// no process of a sandbox has.
//
// Each name of the upper layer gives at most one entry:
//
//   - "add": the lower layers do not show the name.
//   - "modify": they show it. For a directory that the lower layers also
//     show as a directory, only when its mode or owner differs from the
//     topmost such directory, the one overlayfs takes them from; the root of
//     the tree is such a directory and is listed as ".".
//   - "delete": the upper layer holds a whiteout. The entry carries the type
//     of what the whiteout hides and no other attribute. A whiteout that
//     hides nothing is listed all the same, with type "other": the upper
//     layer holds it.
//   - "opaque": the upper directory replaces a directory of the lower layers
//     outright: nothing beneath it shows through, and every name inside it
//     is an "add". A new directory that overlayfs marked opaque where there
//     was nothing to hide is an "add" like any other.
//
// A file that was copied up and left as it was is a "modify": the upper
// layer holds it, and Diff does not read the lower layers' content.
//
// # What an entry holds
//
// Type, permission bits, owner as ids of the sandbox, link count, the names
// of the extended attributes, and for a regular file its apparent size and
// the SHA-256 of its content; for a link, its target as written. Not
// covered: the values of extended attributes; the attributes of links and
// of special files, which are never opened; device numbers; which names
// share an inode (the link count says only that some do).
//
// # What it costs
//
// Every cost a program in the sandbox can drive up has a budget (see
// Budget): entries listed, their encoded size, the depth and the length of a
// path, bytes hashed per file and per walk, directory entries read. Past
// the first two the walk goes on and only counts, so that the counts stay
// exact; past the last one it stops. A directory that is too deep, or whose
// path is too long, is listed and not entered. A file over a hashing budget
// is listed with its size and without a hash. Descriptors in use never
// exceed one per layer for each level of depth, and one more for the file
// being read. The caller's context is checked at every entry and between
// chunks of a file. A budget that was reached is named in the result, and
// an entry that was kept without its content says why.
//
// A HashCache spares the commands that follow one another over the same
// layer the reading of files that did not change. It changes what a walk
// costs and never what it returns.
//
// # When something cannot be read
//
// A file or a link of the upper layer that cannot be read is listed without
// its content, and says so: a program in the sandbox cannot keep the rest
// of the layer out of a record by making one entry hard to read. A
// directory of the upper layer that cannot be opened is listed too, and the
// walk goes on, but it ends as a failure: what the directory holds was not
// seen. A lower layer that cannot be read ends the walk at once: without it
// the label of a name cannot be told, and a guess would be signed.
package differ
