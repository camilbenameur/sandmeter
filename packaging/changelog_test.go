package packaging

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestReleaseNotes: the notes of a release are the section of the changelog
// for that version, whole and alone, and a version without notes is an
// error.
func TestReleaseNotes(t *testing.T) {
	changelog := filepath.Join(t.TempDir(), "CHANGELOG.md")
	write(t, changelog, `# Changelog

Introduction that belongs to no version.

## [Unreleased]

### Added

- Something not released yet.

## [0.2.0] - 2027-01-10

### Changed

- Second release.

  With a second paragraph.

## [0.1.0] - 2026-12-01

### Added

- First release.

## [0.0.9] - 2026-11-30

## [0.0.8] - 2026-11-29

- The oldest.

[0.2.0]: https://example.org/compare/v0.1.0...v0.2.0
`)
	notes := script(t, "release-notes.sh")
	env := os.Environ()
	for _, c := range []struct{ version, want string }{
		{"0.2.0", "### Changed\n\n- Second release.\n\n  With a second paragraph.\n"},
		{"v0.2.0", "### Changed\n\n- Second release.\n\n  With a second paragraph.\n"},
		{"v0.1.0", "### Added\n\n- First release.\n"},
		{"Unreleased", "### Added\n\n- Something not released yet.\n"},
		// The last section stops before the link definitions.
		{"0.0.8", "- The oldest.\n"},
	} {
		r := run(t, ".", env, notes, c.version, changelog)
		if r.code != 0 || r.stdout != c.want {
			t.Errorf("release-notes.sh %s: status %d, output %q, stderr %q; want %q", c.version, r.code, r.stdout, r.stderr, c.want)
		}
	}
	for _, version := range []string{"0.3.0", "v0.1", "0.1.0-rc.1", "0.0.9", "Changelog", ""} {
		r := run(t, ".", env, notes, version, changelog)
		if r.code == 0 || r.stdout != "" || !strings.Contains(r.stderr, "no section") {
			t.Errorf("release-notes.sh %q: status %d, output %q, stderr %q; want a failure that names the missing section", version, r.code, r.stdout, r.stderr)
		}
	}
	// The real changelog has the section the next release is written from,
	// with the headings a reader looks for.
	r := run(t, ".", env, notes, "Unreleased")
	if r.code != 0 {
		t.Fatalf("the changelog has no Unreleased section: %s", r.stderr)
	}
	for _, heading := range []string{"### Added", "### Changed", "### Removed", "### Security", "### Withdrawn claims and refused capabilities"} {
		if !strings.Contains(r.stdout, heading+"\n") {
			t.Errorf("the Unreleased section has no %q", heading)
		}
	}
}
