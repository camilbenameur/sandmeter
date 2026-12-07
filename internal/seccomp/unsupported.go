//go:build !(linux && (amd64 || arm64)) || seccomp_stub

package seccomp

import (
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
)

// This file is the whole package on a platform that has no profiles: it
// lets a program that links the package build there, and says so when it is
// asked for a filter.

// errUnsupported is the answer to every request for a profile or a program
// on this platform. It wraps errors.ErrUnsupported.
var errUnsupported = fmt.Errorf("seccomp: syscall filters are built for linux on amd64 and arm64, not for %s/%s: %w", runtime.GOOS, runtime.GOARCH, errors.ErrUnsupported)

// Ruleset is a profile. There is none on this platform.
type Ruleset struct{}

// Program is a filter program. There is none on this platform.
type Program struct{}

// Named returns ErrNoFilter for "off", as everywhere, and otherwise an error
// that wraps errors.ErrUnsupported: this platform has no profile to give.
func Named(name string) (Ruleset, error) {
	switch name {
	case profileOff:
		return Ruleset{}, ErrNoFilter
	case profileDefault, profileCompat:
		return Ruleset{}, errUnsupported
	}
	return Ruleset{}, fmt.Errorf("seccomp: unknown profile %q (the profiles are %q and %q; %q installs no filter)", name, profileDefault, profileCompat, profileOff)
}

// ProgramFromBytes returns an error that wraps errors.ErrUnsupported.
func ProgramFromBytes([]byte) (Program, error) {
	return Program{}, errUnsupported
}

// Name returns the empty string.
func (Ruleset) Name() string { return "" }

// Program returns an error that wraps errors.ErrUnsupported.
func (Ruleset) Program() (Program, error) { return Program{}, errUnsupported }

// ProgramFor returns an error that wraps errors.ErrUnsupported.
func (Ruleset) ProgramFor(string) (Program, error) { return Program{}, errUnsupported }

// OCI returns an error that wraps errors.ErrUnsupported.
func (Ruleset) OCI() (json.RawMessage, error) { return nil, errUnsupported }

// Len returns 0.
func (Program) Len() int { return 0 }

// Bytes returns nil.
func (Program) Bytes() []byte { return nil }

// Digest returns the empty string.
func (Program) Digest() string { return "" }

// Install returns an error that wraps errors.ErrUnsupported.
func (Program) Install() error { return errUnsupported }
