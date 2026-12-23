// Package differ computes, from the host, what a session changed in the
// writable layer of its overlay: the diff that every command record signs.
//
// The directory it reads was written by the program in the sandbox, and so
// were the snapshot layers beneath it. Nothing here follows a link, blocks
// on what it finds, or fails because one entry is hard to read.
//
// There are two walkers. DiffUpper is the walker of the first receipt
// schema, kept so that receipts of that schema keep being produced until
// their writer is removed: the same bytes for a tree within its bounds, and
// a truncated diff past them. Diff is the walker of schema v2, and the rest
// of this comment is about it.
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
// is listed with its size and without a hash. The caller's context is
// checked at every entry and between chunks of a file. A budget that was
// reached is named in the result, and an entry that was kept without its
// content says why.
//
// Descriptors are not bounded by depth alone. The walk holds the directory
// of the upper layer and that of each lower layer that shows through, at
// every level from the root to the one it is in, and one more for the file
// being read: at most (Depth+1) x (1 + the lower layers) + 1, which is 129 x
// 51 + 1 = 6,580 at the default depth over 50 layers, and a sandbox that
// snapshots a deep tree gives every layer below it the same deep directory.
// Budget.Descriptors bounds them: a directory whose descent would pass it is
// listed as too deep, with the reason "depth", and is not entered. The bound
// is itself lowered to the process's limit on open files less a reserve, and
// a walk that cannot hold the root and its lower layers is refused with an
// error that says so. Input.Lowers holds at most MaxLowers directories, the
// most overlayfs stacks.
//
// When a budget cuts the list, the entries that were kept are the first met
// in a depth-first walk, and the kernel hands out the names of a directory in
// an order of its own: they are sorted only within one batch of at most 1,024
// names. A truncated list is therefore an arbitrary subset of the changes,
// not a prefix of the sorted order, and which entries it holds may differ
// between two walks of nearly the same tree. The counts are the only figure
// that covers everything (they are exact unless Counts.Exact says
// otherwise); no one may rely on the subset being stable, Stamp included.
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
// seen. The same goes for a directory of the upper layer whose counterpart in
// a lower layer cannot be opened or asked for its overlay mark: it is listed
// as unreadable, and the walk goes on. A sandbox that can pick a path that
// the upper layer and a layer beneath it share would otherwise end every
// later diff at that path, and hide what the commands after it changed. What
// ends a walk at once is a failure of the lookup itself (a lower layer that
// cannot be asked whether a name exists), a failure to read an upper
// directory's own mark, and a name that is not one path component: without
// the answer the label of a name cannot be told, and a guess would be signed.
//
// A diff that ends with an error is never complete. What the caller does with
// it is its own rule; it must not sign one as complete.
//
// # What the caller provides
//
// The walk is run as the host's root, with CAP_SYS_ADMIN, CAP_DAC_OVERRIDE
// and CAP_DAC_READ_SEARCH. The first reads overlayfs's marks: a process
// without it is told that the trusted attributes do not exist, not that it
// may not read them, and every opaque directory would read as an ordinary
// one, so CheckTrustedXattrs proves it once, on a filesystem like the
// layers'. The other two read layers whose directories a sandbox gave a
// restrictive mode or an owner of its own.
//
// The upper directory is created by the caller, and with the mode and the
// owner of the topmost lower root: the root of the tree is listed, under the
// path ".", when it differs from that one, and a root made with the host's
// own owner would be listed after every command. Entries are paths relative
// to the root of the tree, and that one entry has no name of its own.
package differ
