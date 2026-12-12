// Package seccomp builds and installs the syscall filters of a sandbox.
//
// A filter is a classic BPF program that the kernel runs on every system
// call of a process, and that answers "allow", an errno, or "kill". The
// package assembles it by hand, with no libseccomp and no cgo, from one
// table written in Go.
//
// # Profiles
//
// A policy names one of two profiles, or asks for no filter.
//
//   - "default" is an allow list. A call somebody decided to allow goes
//     through, a short list is refused on purpose with EPERM, and every
//     other number answers ENOSYS, "not implemented", whether the table has
//     a name for it or not. A call that a newer kernel adds is closed until
//     somebody opens it, and a C library that tries it takes its fallback.
//   - "compat" allows every call the table names except the refused ones,
//     and answers ENOSYS to every number the table does not name. It is the
//     deny list this package used to build, with its holes closed, for the
//     program that the allow list breaks.
//   - "off" is not a profile: Named answers ErrNoFilter and the caller
//     installs nothing.
//
// Both profiles share the argument rules: sockets of four families, no
// namespace flag to clone, no injection into a terminal, no change to the
// limit on core files, a personality from a short list. Both refuse
// io_uring and the kernel keyrings, both answer ENOSYS to clone3, and both
// kill a process that makes a call through another calling convention than
// the native one of its architecture, which is how the 32-bit entry of
// x86-64 would otherwise walk around every rule here.
//
// # What it costs
//
// Two refusals break programs that are otherwise ordinary, in both profiles.
// A program that sets the limit on core files to zero for itself, as gpg
// does, takes the refusal for a fatal error: the sandbox keeps that limit at
// 1 so that the host's core handler is never started, and the filter does
// not let a command move it. The deny list this package replaced let that
// call through, so this is new. And a program that asks the kernel for the
// state of the clock with adjtimex or clock_adjtime, as an ntp_gettime
// caller does, gets EPERM, where upstream allows it and the kernel itself
// refuses only the tuning. The deny list refused those two as well. The
// corpus has an entry for gpg that pins the first as a clean refusal.
//
// # Where the table comes from
//
// The allow list started as the default seccomp profile of the Moby
// project, read for the capabilities a sandbox keeps (internal/caps). The
// upstream file is kept unmodified under testdata/moby with its commit and
// licence; nothing but the tests reads it. Every difference from it is a
// line with a reason in upstream.go.
//
// # What holds it together
//
// The numbers of both architectures are generated from the golang.org/x/sys
// module the build uses (go generate, mksysnum), and a test generates them
// again and compares. Every name of those tables must have exactly one
// class, or no profile is built: an update of the module that brings a new
// call stops the tests until somebody has classified it.
//
// The tests then run the four programs, two profiles on two architectures,
// in an emulator over every number and over a grid of arguments, and
// compare with the table; compare the allow list with upstream by name;
// compare each program with a recorded digest; install each profile in a
// real kernel, in a helper process, and make system calls under it; and run
// a Go program, and a corpus of ordinary tools, under the bare default
// profile.
//
// # What a filter cannot do
//
// A filter sees the number of a call and its six arguments as integers. It
// cannot follow a pointer: the kernel reads that memory after the filter
// has answered, so a path, a socket address or the flags of clone3 are out
// of its reach. It does not decide which files or which addresses an
// allowed call may touch. And a bug in the kernel code behind an allowed
// call stays reachable. The filter makes the reachable part of the kernel
// smaller; it stands beside namespaces, capabilities and cgroups, not in
// their place.
//
// # Installing
//
// Program.Install puts a program on every thread of the calling process at
// once, which is the only kind of install that means anything in a Go
// program. A program is handed to another process as bytes (Program.Bytes,
// ProgramFromBytes), and is named in a receipt by Program.Digest. For a
// runtime that builds its own filter, Ruleset.OCI writes the same rules as
// a section of its configuration.
//
// # Platforms
//
// Profiles exist for Linux on amd64 and arm64. On any other platform the
// package builds and every request for a profile or a program returns an
// error that wraps errors.ErrUnsupported.
//
// The build tag seccomp_stub selects that stub on any platform, so that the
// tests of its behaviour run where the profiles do:
//
//	go test -tags seccomp_stub ./internal/seccomp
//
// Nothing else in the module builds with the tag, since the backends use the
// legacy files; it is for this package's tests only.
//
// The legacy files hold the deny-list filter that the two backends still
// build themselves, until they select a profile by name. Until then the
// guarantees above are the package's and not yet the backends': that filter
// has no rule on socket families, fails open on a call it does not know, and
// is installed on the calling thread only.
package seccomp
