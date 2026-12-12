package main

import (
	"runtime/debug"

	"golang.org/x/sys/unix"
)

// labBuild returns the version and the commit of this program, for the
// records it writes. The version is the one stamped at build time, or else
// the module version the Go tool recorded; the commit is the revision the
// Go tool recorded, with "+dirty" when the tree had uncommitted changes.
// What a build does not say reads "unknown".
func labBuild() (ver, commit string) {
	info, ok := debug.ReadBuildInfo()
	return buildFrom(version, info, ok)
}

func buildFrom(stamped string, info *debug.BuildInfo, ok bool) (ver, commit string) {
	ver, commit = stamped, "unknown"
	if !ok || info == nil {
		return ver, commit
	}
	if (ver == "" || ver == "dev") && info.Main.Version != "" && info.Main.Version != "(devel)" {
		ver = info.Main.Version
	}
	dirty := false
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			if s.Value != "" {
				commit = s.Value
			}
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if dirty && commit != "unknown" {
		commit += "+dirty"
	}
	return ver, commit
}

// kernelRelease returns the release of the running kernel, as uname -r.
func kernelRelease() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return "unknown"
	}
	return unix.ByteSliceToString(u.Release[:])
}
