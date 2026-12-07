package packaging

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// script is the absolute path of a script of this directory.
func script(t *testing.T, rel string) string {
	t.Helper()
	abs, err := filepath.Abs(rel)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// notices runs the generator of the third-party notices.
func notices(t *testing.T, args ...string) result {
	t.Helper()
	return run(t, ".", os.Environ(), script(t, "notices/gen.sh"), args...)
}

// TestLicenceNames: the generator names a licence from its text. A text it
// does not know is "unknown", which no list allows, and the licences that
// put conditions on the whole binary are named for what they are.
func TestLicenceNames(t *testing.T) {
	dir := t.TempDir()
	const (
		mit    = "Permission is hereby granted, free of charge, to any person obtaining a copy\nof this software and associated documentation files (the \"Software\"), to deal\nin the Software without restriction.\n"
		bsd3   = "Redistribution and use in source and binary forms, with or without\nmodification, are permitted provided that the following conditions are met:\n* Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote products derived from\nthis software without specific prior written permission.\n"
		bsd2   = "Redistribution and use in source and binary forms, with or without\nmodification, are permitted provided that the following conditions are met:\n1. Redistributions of source code must retain the above copyright notice.\n"
		apache = "                                 Apache License\n                           Version 2.0, January 2004\n                        http://www.apache.org/licenses/\n"
		gpl    = "                    GNU GENERAL PUBLIC LICENSE\n                       Version 3, 29 June 2007\n"
		lgpl   = "                   GNU LESSER GENERAL PUBLIC LICENSE\n                       Version 3, 29 June 2007\n  This version of the GNU Lesser General Public License incorporates\nthe terms and conditions of version 3 of the GNU General Public License.\n"
		agpl   = "                    GNU AFFERO GENERAL PUBLIC LICENSE\n                       Version 3, 19 November 2007\n"
		mpl    = "Mozilla Public License Version 2.0\n1.12. \"Secondary License\" means either the GNU General Public License, Version 2.0, or later.\n"
		isc    = "Permission to use, copy, modify, and/or distribute this software for any\npurpose with or without fee is hereby granted.\n"
	)
	allowed := map[string]bool{}
	for _, line := range strings.Split(read(t, "packaging/notices/allowed.txt"), "\n") {
		if line != "" && !strings.HasPrefix(line, "#") {
			allowed[line] = true
		}
	}
	for _, c := range []struct {
		name, text, want string
		ok               bool
	}{
		{"mit", mit, "MIT", true},
		{"bsd3", bsd3, "BSD-3-Clause", true},
		{"bsd2", bsd2, "BSD-2-Clause", true},
		{"apache", apache, "Apache-2.0", true},
		{"isc", isc, "ISC", true},
		{"three-in-one", bsd3 + apache + mit, "Apache-2.0 MIT BSD-3-Clause", true},
		{"bsd3-and-bsd2", bsd3 + bsd2, "BSD-3-Clause BSD-2-Clause", true},
		{"gpl", gpl, "GPL", false},
		{"lgpl", lgpl, "LGPL", false},
		{"agpl", agpl, "AGPL", false},
		{"mpl", mpl, "MPL-2.0", false},
		{"mit-with-gpl", mit + gpl, "MIT GPL", false},
		{"commons", "Attribution-ShareAlike 4.0 International\nCreative Commons Corporation\n", "CC-BY-SA", false},
		{"proprietary", "All rights reserved. No part of this software may be used.\n", "unknown", false},
		{"empty", "", "unknown", false},
	} {
		path := filepath.Join(dir, c.name)
		write(t, path, c.text)
		r := notices(t, "--name", path)
		got := strings.Fields(r.stdout)
		if r.code != 0 || strings.Join(got, " ") != c.want {
			t.Errorf("%s: named %q (status %d, %s), want %q", c.name, got, r.code, r.stderr, c.want)
			continue
		}
		ok := len(got) > 0
		for _, name := range got {
			ok = ok && allowed[name]
		}
		if ok != c.ok {
			t.Errorf("%s: names %q allowed = %v, want %v", c.name, got, ok, c.ok)
		}
	}
	// The list stays what it claims to be: permissive licences only.
	for name := range allowed {
		switch name {
		case "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "MIT":
		default:
			t.Errorf("allowed.txt lists %q: this test must be told why that licence is acceptable in a released binary", name)
		}
	}
}

// TestNoticesAreCurrent: the committed notices are what the generator
// writes for the modules the commands link today. The snapshot build makes
// the same comparison against the binaries it really built.
func TestNoticesAreCurrent(t *testing.T) {
	if testing.Short() {
		t.Skip("lists the dependencies of every command for two architectures")
	}
	if r := notices(t, "--check"); r.code != 0 {
		t.Fatalf("THIRD_PARTY_NOTICES is out of date or a dependency is not acceptable:\n%s", r.stderr)
	}
	text := read(t, "THIRD_PARTY_NOTICES")
	// Every command has its list, and the lab's model SDK is in the lab's
	// list only.
	for _, command := range []string{"sandmeter", "sandmeterd", "sandmeter-probe", "sandmeter-lab"} {
		if _, err := os.Stat(filepath.Join(root, "cmd", command)); err != nil {
			continue
		}
		if !strings.Contains(text, "\n"+command+"\n  the Go runtime and standard library (BSD-3-Clause)\n") {
			t.Errorf("the notices have no list for %s", command)
		}
	}
	// Each exception and each skipped file states its reason.
	for _, list := range []string{"packaging/notices/exceptions.txt", "packaging/notices/skipped.txt", "packaging/notices/vendored.txt"} {
		for _, line := range strings.Split(read(t, list), "\n") {
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if f := strings.Split(line, "\t"); len(f) != 3 || f[0] == "" || f[1] == "" || len(f[2]) < 10 {
				t.Errorf("%s: want three fields separated by tabs, the last one a reason or a source: %q", list, line)
			}
		}
	}
}

// TestLicenceTextsAreReviewed: a licence name is a guess from one sentence,
// so a text that was changed, or never read, stops the generator even when
// it names an allowed licence. The test removes one line of the list of
// reviewed texts and gives another a different hash: each must be refused,
// and the message must say which text and what to do.
func TestLicenceTextsAreReviewed(t *testing.T) {
	if testing.Short() {
		t.Skip("lists the dependencies of every command for two architectures")
	}
	var lines []string
	hash := regexp.MustCompile(`^[0-9a-f]{64}$`)
	for _, line := range strings.Split(read(t, "packaging/notices/reviewed.txt"), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if f := strings.Split(line, "\t"); len(f) != 3 || f[0] == "" || f[1] == "" || !hash.MatchString(f[2]) {
			t.Fatalf("reviewed.txt: want module, file and a SHA-256 separated by tabs: %q", line)
		}
		lines = append(lines, line)
	}
	if len(lines) < 10 {
		t.Fatalf("reviewed.txt lists %d texts", len(lines))
	}
	if !strings.Contains(read(t, "packaging/notices/reviewed.txt"), "\nstd\tLICENSE\t") {
		t.Error("the licence of the Go toolchain, which every binary contains, is not reviewed")
	}
	// A module with a single licence file, to change.
	changed := -1
	for i, line := range lines {
		if strings.HasPrefix(line, "github.com/BurntSushi/toml\tCOPYING\t") {
			changed = i
		}
	}
	if changed < 0 {
		t.Fatal("the test needs the line of github.com/BurntSushi/toml in reviewed.txt")
	}
	mutated := append([]string(nil), lines...)
	mutated[changed] = strings.Split(lines[changed], "\t")[0] + "\tCOPYING\t" + strings.Repeat("0", 64)
	path := filepath.Join(t.TempDir(), "reviewed.txt")
	write(t, path, strings.Join(mutated, "\n")+"\n")
	r := notices(t, "--check", "--reviewed", path)
	if r.code == 0 || !strings.Contains(r.stderr, "github.com/BurntSushi/toml: the text of COPYING is not one that anybody reviewed") || !strings.Contains(r.stderr, "gen.sh --review") {
		t.Errorf("a changed text: status %d\n%s", r.code, r.stderr)
	}
	// With the line gone, --review prints exactly that line.
	write(t, path, strings.Join(append(append([]string(nil), lines[:changed]...), lines[changed+1:]...), "\n")+"\n")
	if r := notices(t, "--review", "--reviewed", path); r.code != 0 || strings.TrimSpace(r.stdout) != lines[changed] {
		t.Errorf("--review with the line missing: status %d, output %q, want %q\n%s", r.code, r.stdout, lines[changed], r.stderr)
	}
}
