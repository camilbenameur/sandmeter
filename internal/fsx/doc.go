// Package fsx holds the few filesystem operations the root side must not get
// wrong: removing a tree that a hostile program shaped, opening a path that
// may hold planted links, replacing a file so that a crash leaves the old one
// or the new one, and creating a directory whose mode does not depend on the
// umask.
//
// Everything here works relative to directory descriptors or on a descriptor
// it opened itself, follows no symbolic link it was not told to follow, and
// keeps no state between calls. Nothing needs privilege by itself: the
// caller needs whatever the files it names require.
//
// # Why not os.RemoveAll
//
// os.RemoveAll keeps one directory descriptor open per level of the tree it
// removes. A sandbox can nest directories deeper than the descriptor limit
// of the service that later deletes them: the removal then fails with "too
// many open files", the session can never be deleted, and every sweep fails
// on it again. RemoveTree uses a constant number of descriptors whatever the
// shape of the tree.
package fsx
