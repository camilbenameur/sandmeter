//go:build linux && (amd64 || arm64) && !seccomp_stub

package seccomp

import (
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

// TestProfilesKeepEveryRefusalOfTheDenyList compares the deny-list filter of
// the legacy files with the two profiles, number by number: whatever the
// deny list refuses, both profiles refuse with the same errno. The compat
// profile is that list carried over, so this is its definition; the default
// profile allows less still.
//
// One difference is meant. The deny list refused personality outright; the
// profiles allow the values that change nothing an attacker cares about,
// the query among them, and refuse the rest as before.
//
// The test goes away with the legacy files: once they are deleted there is
// nothing left to compare with, and the table stands on its own tests.
func TestProfilesKeepEveryRefusalOfTheDenyList(t *testing.T) {
	old, err := Default().Build()
	if err != nil {
		t.Fatal(err)
	}
	a, err := archFor(runtime.GOARCH)
	if err != nil {
		t.Fatal(err)
	}
	if a.audit != nativeArch {
		t.Fatalf("the table of %s has architecture %#x and the legacy filter %#x", a.goarch, a.audit, nativeArch)
	}
	nameOf := map[uint32]string{}
	for _, s := range a.numbers {
		nameOf[s.nr] = s.name
	}
	allowedPersonality := map[uint32]bool{}
	for _, rule := range argRules {
		if rule.call == "personality" {
			for _, v := range rule.values {
				allowedPersonality[v] = true
			}
		}
	}
	// First arguments to try: clone flags, which are also, by number, a
	// personality the profiles allow and one they refuse.
	flags := []uint64{0, 17, unix.CLONE_NEWUSER, unix.CLONE_NEWNS, unix.CLONE_NEWNET, unix.CLONE_NEWPID, unix.CLONE_NEWUTS, unix.CLONE_NEWIPC, unix.CLONE_NEWCGROUP, unix.CLONE_NEWTIME, unix.CLONE_VM | unix.CLONE_THREAD}

	for _, profile := range []string{profileDefault, profileCompat} {
		r, err := Named(profile)
		if err != nil {
			t.Fatal(err)
		}
		p, err := r.Program()
		if err != nil {
			t.Fatal(err)
		}
		refused := 0
		for nr := uint32(0); nr <= a.highest()+50; nr++ {
			for _, arg0 := range flags {
				was := action(run(t, old, seccompData(nr, nativeArch, arg0)))
				if was == actAllow {
					continue
				}
				refused++
				is, err := emulate(p, call{nr: nr, arch: a.audit, args: [6]uint64{arg0}})
				if err != nil {
					t.Fatal(err)
				}
				if nameOf[nr] == "personality" && is == actAllow && allowedPersonality[uint32(arg0)] {
					continue
				}
				if is != was {
					t.Errorf("%s: %s (%d) with first argument %#x: the deny list answers %s and the profile %s", profile, nameOf[nr], nr, arg0, show(was), show(is))
				}
			}
		}
		if refused < 50 {
			t.Errorf("the deny list refused %d of the calls tried: the comparison looked at too little", refused)
		}
	}
}
