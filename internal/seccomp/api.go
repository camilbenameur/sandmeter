package seccomp

import (
	"encoding/json"
	"errors"
)

// The names of the profiles, as a policy writes them.
const (
	profileDefault = "default"
	profileCompat  = "compat"
	profileOff     = "off"
)

// ErrNoFilter is what Named returns for "off": the policy asks for no
// filter, so there is no ruleset and the caller installs nothing. It is a
// value to compare with, not a failure of the package.
var ErrNoFilter = errors.New(`seccomp: profile "off" installs no filter`)

// The exported surface of the package, stated once for every platform. The
// profiles are built in files that compile for Linux on amd64 and arm64
// only; elsewhere a stub answers that the platform is not supported. Both
// must provide exactly this, or the package does not build there: a caller
// never finds out at link time that a function is missing on its platform.
var (
	_ func(name string) (Ruleset, error) = Named
	_ func(b []byte) (Program, error)    = ProgramFromBytes

	_ interface {
		Name() string
		Program() (Program, error)
		ProgramFor(goarch string) (Program, error)
		OCI() (json.RawMessage, error)
	} = Ruleset{}

	_ interface {
		Len() int
		Bytes() []byte
		Digest() string
		Install() error
	} = Program{}
)
