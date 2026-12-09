//go:build linux

package gvisor

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/camilbenameur/sandmeter/internal/cgroup"
)

const (
	// DefaultMinRelease is the oldest release of runsc the backend runs when
	// Config.MinRelease names none. It is the first release that has the
	// fixes for the flaws of the Sentry's and the gofer's handling of device
	// files that this backend knows of (the gofer hands the opening of device
	// special files to the Sentry from the release of 24 August 2026 on, and
	// the fixes of the following week are in), and the first that honours the
	// error number of the OCI seccomp object, for the default action and for
	// each rule. Releases before it would answer EPERM to every refused call,
	// where the profiles answer ENOSYS to the calls they do not know: a
	// program that falls back when a call is absent (a C library that tries
	// clone3 first) would then fail instead. The last was checked in the
	// upstream tags: runsc/specutils/seccomp of release-20261005.0 maps
	// every errno action to EPERM, and the same file of release-20261012.0
	// takes the number of the rule or of the profile. Only release-20261019.0,
	// the one the project's CI job installs, has been run: the floor is the
	// release the source shows, not one that was observed.
	DefaultMinRelease = "release-20261012.0"

	// DefaultPlatform is the runsc platform used when Config.Platform names
	// none. systrap needs no virtualisation and is what the tests run.
	DefaultPlatform = "systrap"

	// MinMemoryBytes is the smallest memory limit the backend runs a command
	// under: the limit covers the Sentry and the gofer as well as the
	// command, and below this a command as small as "true" does not boot.
	MinMemoryBytes = 128 << 20
)

// platforms are the runsc platforms the backend accepts. Only systrap is a
// configuration the project tests; the others are the operator's choice.
var platforms = []string{"systrap", "kvm", "ptrace"}

// defaultRunscPaths are looked at, in this order, when Config.Runsc names
// none. The backend never searches PATH.
var defaultRunscPaths = []string{"/usr/local/bin/runsc", "/usr/bin/runsc"}

// Config configures the backend. The zero value is usable on a host that has
// runsc installed in one of the usual places; the fields that carry a limit or
// an id say what they do when left at zero.
type Config struct {
	// Runsc is the absolute path of the runsc binary. It is never looked up
	// along PATH. Empty means the first of /usr/local/bin/runsc and
	// /usr/bin/runsc that exists, and /usr/local/bin/runsc when none does.
	Runsc string
	// MinRelease is the oldest release of runsc that is run, as
	// "release-20261012.0" or "20261012.0". Empty means DefaultMinRelease. An
	// earlier release than DefaultMinRelease is refused: the floor carries
	// the fixes for known flaws and the error numbers of the syscall
	// profiles, so the operator can raise it and never lower it. The host
	// probe must be given the same path and the same release.
	MinRelease string
	// Platform is the runsc platform. Empty means DefaultPlatform. Only
	// systrap is a configuration that the project tests; the platform that
	// ran is part of what Info reports, so that a record says which.
	Platform string
	// StateDir is the state directory of the service. Capabilities reads it
	// to tell whether a project can be carried (see IDBase), and Start refuses
	// a session directory that is not directly inside it. Empty: Capabilities
	// cannot tell and says that no project is carried, and Start accepts any
	// session directory.
	//
	// Capabilities can read the state directory and the ways above it, not
	// the session directories that do not exist yet: for it to be right, the
	// session directories must be made searchable by the group of IDBase
	// (state.CreateOptions.TraverseGID), which Start reads from the session
	// directory it is given.
	StateDir string
	// CgroupParent is the cgroup under which the session group is created, as
	// an absolute path in the cgroup v2 hierarchy. Empty means
	// cgroup.DirectParent.
	CgroupParent string
	// MinFreeBytes and MinFreeInodes make the free-space floor stricter than
	// the one a Spec carries: a command is refused, and killed, under the
	// larger of the two. Zero leaves the Spec's floor alone.
	MinFreeBytes  int64
	MinFreeInodes int64
	// IDBase is the host id that root of a sandbox maps to, the operator's
	// value. There is no default: zero means that the caller did not pass
	// one, and Capabilities then says that no project is carried, because
	// whether the user namespace mapping can be used depends on whether this
	// id can search the state directory. Start takes the id from the Spec,
	// and refuses a Spec whose id differs from a non-zero IDBase, so that the
	// capabilities and the start of a session cannot disagree.
	IDBase uint32
}

// settled is Config with every default filled in and every value checked.
type settled struct {
	Config
	minRelease release
}

// settle fills in the defaults of c and refuses what cannot be used.
func (c Config) settle() (settled, error) {
	s := settled{Config: c}
	if s.Runsc == "" {
		s.Runsc = defaultRunscPaths[0]
		for _, p := range defaultRunscPaths {
			if _, err := os.Stat(p); err == nil {
				s.Runsc = p
				break
			}
		}
	}
	if !filepath.IsAbs(s.Runsc) || filepath.Clean(s.Runsc) != s.Runsc {
		return settled{}, fmt.Errorf("gvisor: the runsc path %s is not an absolute, clean path: runsc is never looked up along PATH, give the full path of the file", strconv.Quote(s.Runsc))
	}
	if s.MinRelease == "" {
		s.MinRelease = DefaultMinRelease
	}
	var err error
	if s.minRelease, err = parseRelease(s.MinRelease, false); err != nil {
		return settled{}, fmt.Errorf("gvisor: the oldest release of runsc %s: %w", strconv.Quote(s.MinRelease), err)
	}
	if floor, err := parseRelease(DefaultMinRelease, false); err != nil {
		return settled{}, fmt.Errorf("gvisor: the built-in floor %s: %w", strconv.Quote(DefaultMinRelease), err)
	} else if s.minRelease.less(floor) {
		return settled{}, fmt.Errorf("gvisor: the oldest release of runsc %s is older than %s, the oldest this version of sandmeter runs: it lacks fixes for flaws of the Sentry and the gofer and the error numbers of the syscall profiles; name %s or a later release, or leave it empty", strconv.Quote(s.MinRelease), floor, floor)
	}
	if s.Platform == "" {
		s.Platform = DefaultPlatform
	}
	known := false
	for _, p := range platforms {
		known = known || p == s.Platform
	}
	if !known {
		return settled{}, fmt.Errorf("gvisor: the platform %s is none of %s", strconv.Quote(s.Platform), strings.Join(platforms, ", "))
	}
	for what, p := range map[string]string{"state directory": s.StateDir} {
		if p != "" && (!filepath.IsAbs(p) || filepath.Clean(p) != p) {
			return settled{}, fmt.Errorf("gvisor: the %s %s is not an absolute, clean path", what, strconv.Quote(p))
		}
	}
	if s.CgroupParent == "" {
		s.CgroupParent = cgroup.DirectParent
	}
	if s.MinFreeBytes < 0 || s.MinFreeInodes < 0 {
		return settled{}, fmt.Errorf("gvisor: the free-space floor is %d bytes and %d inodes: neither can be negative", s.MinFreeBytes, s.MinFreeInodes)
	}
	return s, nil
}
