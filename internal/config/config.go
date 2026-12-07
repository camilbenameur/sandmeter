// Package config reads the operator file: the one place where root says
// what the members of the sandmeter group may ask the service for.
//
// The file is /etc/sandmeter/config.toml. It sets where the root side keeps
// its state, which host ids sandboxes use, which backends and images are
// allowed, the budgets of each user, the free-space floor, the addresses the
// egress proxy must never reach, and the ceiling: the largest policy a
// member may ask for (see package policy).
//
// # Trust
//
// The file decides what an unprivileged caller can make root do, so it is
// believed only if nobody but root could have written it or put another
// file in its place: Load checks every directory from the root of the
// filesystem down to the file, on descriptors and not on names. A file that
// fails the check is refused whole, with every reason: it is never read "as
// far as it can be trusted", and Load takes no option that skips the check.
// A caller that gets a refusal does not start.
//
// # No file
//
// Without a file the built-in configuration is in force (Builtin). It is
// the conservative one: the native backend only, the default image only, no
// network, no variable passed from a client, finite limits and budgets. The
// default file that packages install writes out the same values, key by
// key, so that installing it, or deleting it, changes nothing.
//
// # Strictness
//
// An unknown key is an error, so that a typing mistake cannot switch a
// protection off. Every fault of a file is reported, not the first one.
// A key left out takes its built-in finite value; zero and an empty value are
// refused; "unlimited" has to be written.
package config

import (
	"net/netip"
	"strings"

	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/policy"
)

// FileVersion is the value of the version key of the operator file.
const FileVersion = 1

// Config is the configuration of the root side: the operator file with
// every key resolved, or the built-in values where the file, or a key of
// it, is absent.
type Config struct {
	// File is the path the configuration was read from. It is empty when
	// the values are the built-in ones because no file exists, and for a
	// configuration that Parse or Builtin made.
	File string
	// Home holds the home directory of the root side and its state
	// directory.
	Home layout.Home
	// IDBase is the host id that root of every sandbox maps to. A sandbox
	// uses layout.IDCount ids from it, and the two service ids sit above
	// them: layout.ReservedIDs ids in all.
	IDBase uint32
	// Backends lists the backends that may run sessions, the default first.
	// It is never empty.
	Backends []string
	// GVisor configures the gVisor backend. It is used only when Backends
	// lists policy.BackendGVisor.
	GVisor GVisor
	// Images says which images a member may use.
	Images Images
	// Budgets are the limits of each user.
	Budgets Budgets
	// Floor is the free-space guard on the filesystem of the state
	// directory.
	Floor Floor
	// DenyExtra lists address prefixes the egress proxy must never connect
	// to, on top of its built-in list. Each prefix is in its masked form,
	// and an IPv4-mapped IPv6 prefix is stored as the IPv4 prefix it
	// stands for.
	DenyExtra []netip.Prefix
	// Ceiling is the largest policy a member may ask for, with every key
	// filled in: the keys the file leaves out hold the values of
	// policy.BuiltinCeiling.
	Ceiling policy.Ceiling
	// CeilingSHA256 is the hash of Ceiling that receipts record: see
	// policy.Ceiling.Hash.
	CeilingSHA256 string
}

// GVisor configures the gVisor backend.
type GVisor struct {
	// Runsc is the absolute path of the runsc binary. PATH is never
	// searched.
	Runsc string
	// Platform is the gVisor platform: one of Platforms.
	Platform string
}

// Platforms lists the gVisor platforms the operator file may name.
var Platforms = []string{"systrap", "kvm", "ptrace"}

// Images says which images a member may use.
type Images struct {
	// Default is the image of a session that names none, pinned by digest.
	// Any member may use it.
	Default string
	// Allow lists the patterns of other references members may use. Empty
	// means the default image only.
	Allow []string
	// Pull says whether a session may trigger the pull of an allowed image
	// that is not in the store yet.
	Pull bool
}

// Budgets are the limits of one user, counted across all of that user's
// connections. Every one is positive: there is no value that means "no
// budget".
type Budgets struct {
	// Sessions is how many sessions may be alive at once, Commands how many
	// commands may run at once, and Connections how many connections to the
	// service the user may hold.
	Sessions    int
	Commands    int
	Connections int
	// WorkspaceBytes and WorkspaceEntries bound one imported project.
	WorkspaceBytes   int64
	WorkspaceEntries int64
	// ReceiptBytes bounds the receipts kept for the user.
	ReceiptBytes int64
}

// Floor is the free space and the free inodes that must remain on the
// filesystem of the state directory. Both are positive: the guard cannot be
// switched off.
type Floor struct {
	MinFreeBytes  int64
	MinFreeInodes int64
}

// maxCount bounds the budgets that are counts. It keeps a value an
// operator mistyped from overflowing the arithmetic of whoever sums them.
const maxCount = 1 << 20

// Builtin returns the configuration in force when no operator file exists.
// It is also what the default file of the packages says, key by key.
func Builtin() Config {
	home, err := layout.NewHome(layout.DefaultHome, "")
	if err != nil {
		// The default home is a constant that NewHome accepts; a test holds
		// it to that.
		panic("config: the default home directory is not valid: " + err.Error())
	}
	c := Config{
		Home:     home,
		IDBase:   layout.DefaultIDBase,
		Backends: []string{policy.BackendNative},
		GVisor:   GVisor{Runsc: "/usr/local/bin/runsc", Platform: "systrap"},
		Images:   Images{Default: layout.DefaultImage},
		Budgets: Budgets{
			Sessions:         8,
			Commands:         4,
			Connections:      16,
			WorkspaceBytes:   2 << 30,
			WorkspaceEntries: 200000,
			ReceiptBytes:     1 << 30,
		},
		Floor:   Floor{MinFreeBytes: 1 << 30, MinFreeInodes: 10000},
		Ceiling: policy.BuiltinCeiling(),
	}
	hash, err := c.Ceiling.Hash()
	if err != nil {
		// The built-in ceiling is valid by construction, and a test holds
		// it to that.
		panic("config: the built-in ceiling is not valid: " + err.Error())
	}
	c.CeilingSHA256 = hash
	return c
}

// DefaultBackend returns the backend of a session that names none: the
// first one the operator enabled.
func (c Config) DefaultBackend() string { return c.Backends[0] }

// BackendEnabled reports whether the operator enabled the backend.
func (c Config) BackendEnabled(name string) bool {
	for _, b := range c.Backends {
		if b == name {
			return true
		}
	}
	return false
}

// Problem is one reason an operator file is refused.
type Problem struct {
	// Where names what is at fault: a key of the file in dotted form, or
	// the path of the file or of a directory above it.
	Where string
	// Detail says what is wrong and, where something can be done, what to
	// do.
	Detail string
}

// Error implements error.
func (p Problem) Error() string { return p.Where + ": " + p.Detail }

// Problems is every reason an operator file is refused. An empty list means
// the file is accepted.
type Problems []Problem

// Err returns nil when the list is empty and the list as an error
// otherwise.
func (ps Problems) Err() error {
	if len(ps) == 0 {
		return nil
	}
	return ps
}

// Error implements error: one problem per line.
func (ps Problems) Error() string {
	lines := make([]string, len(ps))
	for i, p := range ps {
		lines[i] = p.Error()
	}
	return strings.Join(lines, "\n")
}
