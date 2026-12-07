//go:build !(linux && (amd64 || arm64)) || seccomp_stub

package seccomp

import (
	"errors"
	"testing"
)

// On a platform without profiles the package still answers every question
// it is asked: "off" is no filter, as everywhere, and the rest is an error a
// caller can tell from any other.
func TestUnsupportedPlatform(t *testing.T) {
	if r, err := Named("off"); !errors.Is(err, ErrNoFilter) || r.Name() != "" {
		t.Errorf(`Named("off") = %q, %v; want ErrNoFilter`, r.Name(), err)
	}
	for _, name := range []string{"default", "compat"} {
		r, err := Named(name)
		if !errors.Is(err, errors.ErrUnsupported) {
			t.Errorf("Named(%q): error = %v, want one that wraps errors.ErrUnsupported", name, err)
		}
		if _, err := r.Program(); !errors.Is(err, errors.ErrUnsupported) {
			t.Errorf("Program: error = %v", err)
		}
		if _, err := r.ProgramFor("amd64"); !errors.Is(err, errors.ErrUnsupported) {
			t.Errorf("ProgramFor: error = %v", err)
		}
		if _, err := r.OCI(); !errors.Is(err, errors.ErrUnsupported) {
			t.Errorf("OCI: error = %v", err)
		}
	}
	if _, err := Named("no-such-profile"); err == nil || errors.Is(err, errors.ErrUnsupported) || errors.Is(err, ErrNoFilter) {
		t.Errorf("Named of an unknown name: error = %v, want the unknown-profile error", err)
	}
	p, err := ProgramFromBytes(make([]byte, 8))
	if !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("ProgramFromBytes: error = %v", err)
	}
	if p.Len() != 0 || p.Bytes() != nil || p.Digest() != "" {
		t.Errorf("the Program of this platform is not empty")
	}
	if err := p.Install(); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("Install: error = %v", err)
	}
}
