//go:build linux && (amd64 || arm64) && !seccomp_stub

package seccomp

import (
	"errors"
	"fmt"
	"runtime"
)

// Ruleset is a profile: what it answers for every system call, as data. A
// program for an architecture and a section of a runtime configuration are
// made from it. The zero Ruleset is no profile; Named returns the two that
// exist.
type Ruleset struct {
	name  string
	marks map[string]mark
	rules []argRule
}

// Named returns the profile of that name: "default", the allow list, or
// "compat", which allows every call it knows except those it refuses.
//
// "off" is not a profile. For it Named returns ErrNoFilter and the caller
// installs nothing; whether a policy may ask for that is not this package's
// decision. Any other name is an error.
//
// Named also fails when the table of calls and the tables of numbers have
// drifted apart, which the tests of the package catch first: no filter is
// better refused than built from a table with a hole.
func Named(name string) (Ruleset, error) {
	switch name {
	case profileDefault, profileCompat:
		return newRuleset(name, table, argRules)
	case profileOff:
		return Ruleset{}, ErrNoFilter
	}
	return Ruleset{}, fmt.Errorf("seccomp: unknown profile %q (the profiles are %q and %q; %q installs no filter)", name, profileDefault, profileCompat, profileOff)
}

// newRuleset makes a profile from a table and its rules, after checking
// them against the tables of numbers.
func newRuleset(name string, marks map[string]mark, rules []argRule) (Ruleset, error) {
	if err := checkTable(marks, rules); err != nil {
		return Ruleset{}, err
	}
	return Ruleset{name: name, marks: marks, rules: rules}, nil
}

// Name returns the name the profile was asked for by.
func (r Ruleset) Name() string {
	return r.name
}

// Program returns the filter program of the profile for the architecture
// this process runs on.
func (r Ruleset) Program() (Program, error) {
	return r.ProgramFor(runtime.GOARCH)
}

// ProgramFor returns the filter program of the profile for the architecture
// with that Go name, "amd64" or "arm64". A program is only ever installed on
// its own architecture; the other one is for what reads programs without
// running them, the tests first.
//
// The program is the same for the same profile and architecture every time:
// its digest names it.
func (r Ruleset) ProgramFor(goarch string) (Program, error) {
	if r.name == "" {
		return Program{}, errors.New("seccomp: no profile: a Ruleset comes from Named")
	}
	a, err := archFor(goarch)
	if err != nil {
		return Program{}, err
	}
	insns, err := assemble(r.name, a, r.marks, r.rules)
	if err != nil {
		return Program{}, err
	}
	return Program{insns: insns}, nil
}
