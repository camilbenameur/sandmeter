// Package seccomp builds and installs seccomp-BPF system call filters by
// hand: classic BPF assembled in Go, with no libseccomp and no cgo.
//
// It holds the deny-list filter of the two backends, in the legacy files.
package seccomp
