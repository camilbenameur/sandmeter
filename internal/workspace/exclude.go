package workspace

import (
	"fmt"
	"path"
	"strings"
)

// matcher decides which paths of a project are left out of the pack.
//
// A pattern is written the way a line of an ignore file is, with fewer
// features:
//
//   - A pattern without a slash is matched with path.Match against the base
//     name of every path, at any depth: "*.log" leaves out every file or
//     directory that ends in .log.
//   - A pattern with a slash is matched against the whole path, relative to
//     the project directory and with "/" between components: "build/out"
//     leaves out that one path and nothing of the same name elsewhere. A
//     leading slash anchors a single name the same way: "/build" leaves out
//     the top-level build and not src/build.
//   - A trailing slash restricts the pattern to directories: "node_modules/"
//     leaves out directories of that name and not a file called
//     node_modules.
//   - A directory that is left out is not entered.
//
// path.Match has no "**": a star never matches a slash. Nothing is left out
// by default, the .git directory included: whether a project's version
// control data belongs in a sandbox is the user's decision, and a silent
// default would make a sandbox see another project than the one on disk.
type matcher struct {
	patterns []pattern
}

type pattern struct {
	// glob is the pattern for path.Match, without a trailing or leading
	// slash.
	glob string
	// whole says that glob is compared with the whole relative path and not
	// with the base name.
	whole bool
	// dirOnly says that the pattern applies to directories only.
	dirOnly bool
}

// compileExcludes parses patterns. A pattern that path.Match refuses, or one
// that is empty, is an error that names it: a mistake in an exclusion must
// not turn into a project that is packed whole.
func compileExcludes(patterns []string) (*matcher, error) {
	m := &matcher{}
	for _, raw := range patterns {
		p := raw
		dirOnly := strings.HasSuffix(p, "/")
		p = strings.TrimRight(p, "/")
		// A pattern with a slash anywhere but the end is anchored to the
		// project directory, a leading slash included: "/build" is the
		// directory build at the top, and not every directory of that name.
		whole := strings.Contains(p, "/")
		p = strings.TrimLeft(p, "/")
		if p == "" || p == "." || p == ".." || strings.ContainsRune(p, 0) {
			return nil, fmt.Errorf("the exclude pattern %q matches nothing useful: write a name, a glob such as \"*.log\" or a path such as \"build/out\"", raw)
		}
		if _, err := path.Match(p, ""); err != nil {
			return nil, fmt.Errorf("the exclude pattern %q is malformed: %v", raw, err)
		}
		m.patterns = append(m.patterns, pattern{
			glob:    p,
			whole:   whole,
			dirOnly: dirOnly,
		})
	}
	return m, nil
}

// excluded reports whether the path rel, a directory or not, is left out.
func (m *matcher) excluded(rel string, isDir bool) bool {
	if m == nil || len(m.patterns) == 0 {
		return false
	}
	base := rel
	if i := strings.LastIndexByte(rel, '/'); i >= 0 {
		base = rel[i+1:]
	}
	for _, p := range m.patterns {
		if p.dirOnly && !isDir {
			continue
		}
		subject := base
		if p.whole {
			subject = rel
		}
		if ok, _ := path.Match(p.glob, subject); ok {
			return true
		}
	}
	return false
}

// secretRule is one row of the table of file names that look like secrets.
type secretRule struct {
	// Glob is matched with path.Match against the base name of a file.
	Glob string
	// Dir, when it is set, requires the file to lie directly in a directory
	// of that name.
	Dir string
	// Why says what the file usually holds.
	Why string
}

// secretRules lists the files that Pack warns about. They are packed all the
// same: the user may want them in the sandbox, and a pack that dropped them
// silently would be a pack that does not match the project. The warning is
// there so that a person who did not think of them sees the list.
//
// The list is an aid and not a guarantee. It is short on purpose: it names
// the files that tools of every kind use for credentials, by their usual
// names, and it knows nothing about a secret in a file called config.json,
// or in a source file. A project that holds credentials of any other kind
// needs an exclude pattern of its own.
var secretRules = []secretRule{
	{Glob: ".env", Why: "environment file, often holds API keys and passwords"},
	{Glob: ".env.*", Why: "environment file, often holds API keys and passwords"},
	{Glob: "*.pem", Why: "private key or certificate bundle"},
	{Glob: "*.key", Why: "private key"},
	{Glob: "id_rsa*", Why: "ssh private key"},
	{Glob: "id_ed25519*", Why: "ssh private key"},
	{Glob: ".npmrc", Why: "package registry credentials"},
	{Glob: ".netrc", Why: "login and password for network hosts"},
	{Glob: ".pypirc", Why: "package index credentials"},
	{Glob: "credentials", Dir: ".aws", Why: "cloud account credentials"},
}

// secretWhy returns why a regular file at rel looks like a secret, or "".
func secretWhy(rel string) string {
	base, dir := rel, ""
	if i := strings.LastIndexByte(rel, '/'); i >= 0 {
		base, dir = rel[i+1:], rel[:i]
		if j := strings.LastIndexByte(dir, '/'); j >= 0 {
			dir = dir[j+1:]
		}
	}
	for _, r := range secretRules {
		if r.Dir != "" && r.Dir != dir {
			continue
		}
		if ok, _ := path.Match(r.Glob, base); ok {
			return r.Why
		}
	}
	return ""
}
