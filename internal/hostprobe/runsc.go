package hostprobe

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/camilbenameur/sandmeter/policy"
)

// The check of the gVisor runtime: which file is run, by whom it can be
// replaced, and how old it is.

// release is a release of runsc: the day it was cut and its number on that
// day, as in "release-20261019.0".
type release struct{ day, n uint64 }

func (r release) less(o release) bool { return r.day < o.day || (r.day == o.day && r.n < o.n) }

func (r release) String() string { return fmt.Sprintf("release-%d.%d", r.day, r.n) }

// parseRunscRelease reads "release-20261019.0" or "20261019.0".
func parseRunscRelease(s string) (release, bool) {
	s = strings.TrimPrefix(s, "release-")
	day, n, found := strings.Cut(s, ".")
	if !found || len(day) != 8 {
		return release{}, false
	}
	// A release cut from a branch carries more after the number
	// ("20261019.0-12-gabcdef"): the number ends at the first other byte.
	end := 0
	for end < len(n) && n[end] >= '0' && n[end] <= '9' {
		end++
	}
	d, err1 := strconv.ParseUint(day, 10, 32)
	m, err2 := strconv.ParseUint(n[:end], 10, 32)
	if err1 != nil || err2 != nil {
		return release{}, false
	}
	return release{d, m}, true
}

// runscVersion finds the release in the output of "runsc --version", whose
// first line reads "runsc version release-20261019.0".
func runscVersion(out string) (release, string, bool) {
	line, _, _ := strings.Cut(out, "\n")
	text, found := strings.CutPrefix(strings.TrimSpace(line), "runsc version ")
	if !found {
		return release{}, strings.TrimSpace(line), false
	}
	r, ok := parseRunscRelease(text)
	return r, text, ok
}

func (p *probe) checkRunsc(ctx context.Context) Check {
	if !p.enabled(policy.BackendGVisor) {
		return unknown("", "not checked: the gvisor backend is not enabled")
	}
	const fix = "install runsc as root, mode 0755, in a directory that root owns down from /, and name that file in backends.gvisor.runsc of the operator file"
	path := p.opts.RunscPath
	if path == "" {
		return no(fix, "the gvisor backend is enabled and no runsc path was given")
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return no(fix, "the runsc path %s is not an absolute, clean path: runsc is never looked for along PATH", strconv.Quote(path))
	}
	minimum, ok := parseRunscRelease(p.opts.RunscMinimum)
	if !ok {
		return unknown("", "the probe was given no oldest accepted release of runsc (%s): any release would pass, so none does", strconv.Quote(p.opts.RunscMinimum))
	}

	// Invariant: the file is run only after the walk found that nobody but
	// root can replace it or any directory that leads to it. The probe runs
	// as root in the service, and so does the backend afterwards.
	real, st, err := p.walk(path)
	var u *errUntrusted
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return no(fix, "runsc is not installed at %s", path)
	case errors.As(err, &u):
		return no(fix, "runsc at %s cannot be trusted: %s", path, u.reason)
	case err != nil:
		return unknown("", "runsc at %s could not be examined (%s)", path, why(err))
	case st.Mode&fs.ModeSymlink != 0:
		return no(fix, "%s is a symbolic link: name the file itself", path)
	case !st.Mode.IsRegular():
		return no(fix, "%s is not a regular file", path)
	case st.Mode.Perm()&0o111 == 0:
		return no(fix, "%s is not executable (mode %04o)", path, st.Mode.Perm())
	}
	if err := rootOnly(real, st); err != nil {
		return no(fix, "runsc at %s cannot be trusted: %v", path, err)
	}

	out, err := p.host.Command(ctx, real, "--version")
	if errors.Is(ctx.Err(), context.Canceled) {
		return unknown("", "the probe was cancelled while %s --version ran", path)
	}
	if ctx.Err() != nil {
		return no("check the runsc binary by hand: "+path+" --version", "%s --version timed out: it did not answer within %s", path, p.timeout)
	}
	if err != nil {
		return no(fix, "%s --version failed: %v", path, err)
	}
	found, text, ok := runscVersion(string(out))
	if !ok {
		return no(fix, "%s --version printed %s, which is not a runsc release", path, strconv.Quote(text))
	}
	if found.less(minimum) {
		return no("install runsc "+minimum.String()+" or a later release", "runsc at %s is %s, older than %s, the oldest release the gvisor backend accepts", path, found, minimum)
	}
	return yes("runsc at %s is %s (oldest accepted: %s) and root's alone to change", path, found, minimum)
}
