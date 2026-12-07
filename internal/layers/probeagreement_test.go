//go:build linux

package layers

import (
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/hostprobe"
)

// The host probe mounts a scratch overlay with the options a session's
// overlay gets, and its yes is a statement about the mount a sandbox will
// have. This package keeps its own copy of the options and its own reader of
// what the kernel reports, because it sits below no one that could hand them
// over; the tests here hold the copies to the probe's.

// TestPinnedOptionsAreTheOnesTheProbeTried: the string this package mounts
// with is the one the probe mounted with, and the mount carries the flags
// the probe's did.
func TestPinnedOptionsAreTheOnesTheProbeTried(t *testing.T) {
	if pinned != hostprobe.OverlayOptions {
		t.Errorf("layers pins %q and the probe mounts with %q", pinned, hostprobe.OverlayOptions)
	}
	tree, h := newTree(t)
	if opts := tree.optionString(2); !strings.HasSuffix(opts, ","+hostprobe.OverlayOptions) {
		t.Errorf("the option string %q does not end with the probe's options %q", opts, hostprobe.OverlayOptions)
	}
	m, err := tree.Mount(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer m.Unmount(t.Context())
	got, ok := h.mounts[tree.path("root")]
	if !ok {
		t.Fatal("the overlay was not mounted")
	}
	if got.flags != uintptr(hostprobe.OverlayFlags) {
		t.Errorf("the overlay is mounted with flags %#x, the probe's are %#x", got.flags, uintptr(hostprobe.OverlayFlags))
	}
	if !strings.HasSuffix(got.data, ","+hostprobe.OverlayOptions) {
		t.Errorf("the overlay is mounted with %q, which does not end with the probe's options", got.data)
	}
}

// tableHost answers the mount table of a test and nothing else.
type tableHost struct {
	host
	table string
}

func (h tableHost) mountinfo() ([]byte, error) { return []byte(h.table), nil }

// TestReadBackIsNoStricterThanTheProbe: on the table of read-backs the
// probe's own tests use (the kernels of continuous integration, kernels with
// the opposite defaults, options listed or left out), whatever JudgeOverlay
// does not refuse is accepted by this package's reader too: a mount the
// probe vouched for must not be unmounted again as contradicting the pinned
// options. Where the kernel lists an option with another value, or the mount
// lost a flag, both refuse.
func TestReadBackIsNoStricterThanTheProbe(t *testing.T) {
	const base = "rw,lowerdir=/s/l1:/s/l2,upperdir=/s/u,workdir=/s/w"
	ubuntu := map[string]string{"index": "N", "metacopy": "N", "redirect_dir": "N", "redirect_always_follow": "Y", "xino_auto": "Y"}
	opposite := map[string]string{"index": "Y", "metacopy": "Y", "redirect_dir": "N", "redirect_always_follow": "N", "xino_auto": "N"}
	for _, tc := range []struct {
		name string
		rb   hostprobe.MountReadBack
		// bothRefuse is set where the report itself contradicts what was
		// asked, as opposed to a default that the probe reads from the
		// module's parameters and this package cannot.
		bothRefuse bool
	}{
		{"the defaults of the runners", hostprobe.MountReadBack{MountOptions: "rw,nosuid,nodev,relatime", SuperOptions: base + ",redirect_dir=nofollow,uuid=on,nouserxattr", Defaults: ubuntu}, false},
		{"every option listed", hostprobe.MountReadBack{MountOptions: "rw,nosuid,nodev,relatime", SuperOptions: base + ",index=off,metacopy=off,redirect_dir=nofollow,xino=auto"}, false},
		{"a kernel whose defaults are the opposite and that lists them all", hostprobe.MountReadBack{MountOptions: "rw,nosuid,nodev", SuperOptions: base + ",index=off,metacopy=off,xino=auto", Defaults: opposite}, false},
		{"the kernel reports another value", hostprobe.MountReadBack{MountOptions: "rw,nosuid,nodev", SuperOptions: base + ",index=on,redirect_dir=nofollow", Defaults: ubuntu}, true},
		{"redirect_dir is followed", hostprobe.MountReadBack{MountOptions: "rw,nosuid,nodev", SuperOptions: base + ",redirect_dir=follow", Defaults: ubuntu}, true},
		{"metacopy listed on", hostprobe.MountReadBack{MountOptions: "rw,nosuid,nodev", SuperOptions: base + ",metacopy=on,redirect_dir=nofollow", Defaults: ubuntu}, true},
		{"the mount lost nosuid", hostprobe.MountReadBack{MountOptions: "rw,nodev,relatime", SuperOptions: base + ",redirect_dir=nofollow", Defaults: ubuntu}, true},
		{"the mount lost nodev", hostprobe.MountReadBack{MountOptions: "rw,nosuid,relatime", SuperOptions: base + ",redirect_dir=nofollow", Defaults: ubuntu}, true},
		// The probe cannot tell and says Unknown; this package has no
		// defaults to read and accepts what is not listed.
		{"the defaults could not be read", hostprobe.MountReadBack{MountOptions: "rw,nosuid,nodev", SuperOptions: base + ",redirect_dir=nofollow"}, false},
		{"one default could not be read", hostprobe.MountReadBack{MountOptions: "rw,nosuid,nodev", SuperOptions: base + ",redirect_dir=nofollow", Defaults: map[string]string{"index": "N", "xino_auto": "Y"}}, false},
		// xino is left to the kernel on both sides.
		{"xino listed as off", hostprobe.MountReadBack{MountOptions: "rw,nosuid,nodev", SuperOptions: base + ",redirect_dir=nofollow,xino=off", Defaults: ubuntu}, false},
		{"xino unlisted and off by default", hostprobe.MountReadBack{MountOptions: "rw,nosuid,nodev", SuperOptions: base + ",redirect_dir=nofollow", Defaults: map[string]string{"index": "N", "metacopy": "N", "redirect_dir": "N", "redirect_always_follow": "Y", "xino_auto": "N"}}, false},
		{"xino unlisted and its default unreadable", hostprobe.MountReadBack{MountOptions: "rw,nosuid,nodev", SuperOptions: base + ",redirect_dir=nofollow", Defaults: map[string]string{"index": "N", "metacopy": "N", "redirect_dir": "N", "redirect_always_follow": "Y"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const root = "/s/session/root"
			line := "40 22 0:50 / " + root + " " + tc.rb.MountOptions + " master:1 - overlay overlay " + tc.rb.SuperOptions + "\n"
			tree := &Tree{h: tableHost{table: line}}
			reported, err := tree.reportedOptions(root)
			if err == nil {
				err = checkReported(reported)
			}
			judged := hostprobe.JudgeOverlay(tc.rb)
			switch {
			case judged.Outcome != hostprobe.No && err != nil:
				t.Errorf("the probe says %s (%s) and this package refuses the same read-back: %v", judged.Outcome, judged.Detail, err)
			case tc.bothRefuse && (judged.Outcome != hostprobe.No || err == nil):
				t.Errorf("a report that contradicts the pinned options: the probe says %s, this package says %v", judged.Outcome, err)
			}
		})
	}
}
