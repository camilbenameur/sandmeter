package hostprobe

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// The checks about the state directory: the room left on its filesystem,
// and the two that mount an overlay there. This file holds the rule that
// decides whether those two may run, and how their result is read; the
// mounting itself is in mounts.go.

// The filesystems a state directory is likely to be on, by magic number,
// for the detail of the free-space check. The overlay check is what decides
// whether one of them will do; the name is there for the reader.
var fsNames = map[int64]string{
	unix.EXT4_SUPER_MAGIC:      "ext4",
	unix.XFS_SUPER_MAGIC:       "xfs",
	unix.BTRFS_SUPER_MAGIC:     "btrfs",
	unix.TMPFS_MAGIC:           "tmpfs",
	unix.OVERLAYFS_SUPER_MAGIC: "overlay",
	unix.F2FS_SUPER_MAGIC:      "f2fs",
	unix.NFS_SUPER_MAGIC:       "nfs",
	unix.FUSE_SUPER_MAGIC:      "fuse",
	unix.V9FS_MAGIC:            "9p",
	unix.SMB2_SUPER_MAGIC:      "smb",
	0x2fc12fc1:                 "zfs",
}

func fsName(magic int64) string {
	if name, ok := fsNames[magic]; ok {
		return name
	}
	return fmt.Sprintf("a filesystem of type %#x", magic)
}

// size writes a number of bytes the way the operator file does.
func size(n uint64) string {
	switch {
	case n >= 1<<30:
		return strconv.FormatFloat(float64(n)/(1<<30), 'f', 1, 64) + " GiB"
	case n >= 1<<20:
		return strconv.FormatFloat(float64(n)/(1<<20), 'f', 1, 64) + " MiB"
	}
	return strconv.FormatUint(n, 10) + " bytes"
}

func (p *probe) checkStateSpace(context.Context) Check {
	if p.homeErr != nil {
		return no("correct the paths in the operator file", "%v", p.homeErr)
	}
	if p.opts.MinFreeBytes <= 0 || p.opts.MinFreeInodes <= 0 {
		return unknown("", "the probe was given no free-space floor (%d bytes, %d inodes): the guard is always on, and both are positive", p.opts.MinFreeBytes, p.opts.MinFreeInodes)
	}
	// The state directory may not exist yet: the filesystem it will be on
	// is the one of the nearest directory above it that does.
	dir := p.home.State()
	st, err := p.host.Statfs(dir)
	for errors.Is(err, fs.ErrNotExist) && dir != "/" {
		dir = filepath.Dir(dir)
		st, err = p.host.Statfs(dir)
	}
	if err != nil {
		return unknown("", "the filesystem of the state directory %s could not be examined (%s)", p.home.State(), why(err))
	}
	const fix = "free space on the filesystem of the state directory, move it with paths.state in the operator file, or lower the floor there"
	name := fsName(st.Type)
	minBytes, minInodes := uint64(p.opts.MinFreeBytes), uint64(p.opts.MinFreeInodes)
	if st.FreeBytes < minBytes {
		return no(fix, "the state directory is on %s with %s free, under the floor of %s: no command would start", name, size(st.FreeBytes), size(minBytes))
	}
	if st.Inodes == 0 {
		// The filesystem allocates inodes as it goes and reports none.
		return yes("the state directory is on %s with %s free (floor %s); the filesystem does not count inodes", name, size(st.FreeBytes), size(minBytes))
	}
	if st.FreeInodes < minInodes {
		return no(fix, "the state directory is on %s with %d inodes free, under the floor of %d: no command would start", name, st.FreeInodes, minInodes)
	}
	return yes("the state directory is on %s with %s and %d inodes free (floor %s and %d inodes)", name, size(st.FreeBytes), st.FreeInodes, size(minBytes), minInodes)
}

// needsService is how the detail of a check that was not allowed to run
// begins.
const needsService = "needs the root service"

// mayTry reports whether this run may carry out the checks that create
// something, and why not.
//
// Invariant: the probe never changes the mount table of the host, and
// creates nothing on a machine where it was not asked to. A trial runs only
// when the process is root and its mount namespace is not the one of
// process 1, which is the situation of a worker of the root service: what
// it mounts is seen by nobody else and is gone with it. Two things stand in
// for the comparison with process 1: the root tests of this package force
// the trials, on machines that are thrown away; and a worker that cannot
// read the namespace of process 1 (the packaged unit drops CAP_SYS_PTRACE,
// which the kernel asks for before it shows the namespace of a process that
// holds capabilities the reader does not) says that it entered a mount
// namespace of its own. That statement is not taken on trust: it is a claim
// that every mount of the namespace was made a slave, which the mount table
// shows, so a table with any mount that still shares its events refuses it.
// Every other caller gets Unknown, and the functions that mount or start a
// child are not called at all.
func (p *probe) mayTry() (ok bool, reason string) {
	if p.opts.Trials == TrialsNever {
		return false, "not tried: this run was told to create nothing"
	}
	if uid := p.host.Geteuid(); uid != 0 {
		return false, needsService + ": the probe ran as uid " + strconv.Itoa(uid)
	}
	if p.opts.Trials == trialsForced {
		return true, ""
	}
	own, err := p.host.Readlink("/proc/self/ns/mnt")
	if err != nil {
		return false, needsService + ": the mount namespace of the probe could not be read (" + why(err) + ")"
	}
	host, err := p.host.Readlink("/proc/1/ns/mnt")
	if err != nil {
		if !p.opts.PrivateMountNamespace {
			return false, needsService + ": the mount namespace of the host could not be read (" + why(err) + "); the root service tells the probe that it made a mount namespace of its own, and this run was not told"
		}
		// The comparison is out of reach, and the caller says it made the
		// namespace with every mount a slave. The table is what shows it.
		table, err := p.read("proc/self/mountinfo")
		if err != nil {
			return false, needsService + ": the mount namespace of the host could not be read, and the mount table that would show the caller's statement of a private one could not be read either (" + why(err) + ")"
		}
		for _, m := range parseMountinfo(table) {
			if strings.Contains(m.propagation, "shared:") {
				return false, needsService + ": the caller says it made a mount namespace of its own with every mount a slave, and the mount at " + printable(m.point) + " is still shared with other mount namespaces"
			}
		}
		return true, ""
	}
	if own == host {
		return false, needsService + ": the probe ran in the mount namespace of the host, where it mounts nothing"
	}
	return true, ""
}

// errUntrustedState is how the detail of a mount trial begins when the path
// of the state directory is one that somebody other than root can change.
const errUntrustedState = "needs a root-only state path"

// mayMount is mayTry for the two checks that mount inside the state
// directory. On top of it, the mount that holds the state directory must
// not be shared: a mount made below a shared one is copied into every mount
// namespace of its peer group, the host's among them, however private the
// namespace of the probe looks.
//
// Invariant: the trials run as root under a path the operator chose, mount
// into it, unmount it by path and remove what is below it. Every directory
// from the root down to the state directory is therefore root's alone to
// change (the walk of the installation check), or no trial runs: a parent
// that another user can write could be swapped for a link between the
// check and the unmount, and the cleanup would follow it.
func (p *probe) mayMount() (ok bool, reason string) {
	if p.homeErr != nil {
		return false, p.homeErr.Error()
	}
	if ok, reason := p.mayTry(); !ok {
		return false, reason
	}
	if p.opts.Trials == trialsForced {
		return true, ""
	}
	// The mount table names real paths: a link in the way, such as
	// /var/lib/sandmeter pointing into a shared /data, would otherwise make
	// the lookup stop at a private mount above it.
	state, err := p.realState()
	if err != nil {
		return false, needsService + ": the real path of the state directory could not be found (" + why(err) + ")"
	}
	switch resolved, st, err := p.walk(state); {
	case errors.Is(err, fs.ErrNotExist):
		// Nothing to mount into yet: the trial says that the store is not
		// set up.
	case err != nil:
		var u *errUntrusted
		if errors.As(err, &u) {
			return false, errUntrustedState + ": " + u.reason + ", so the probe mounts nothing below it"
		}
		return false, needsService + ": the path of the state directory could not be examined (" + why(err) + ")"
	default:
		if err := rootOnly(resolved, st); err != nil {
			return false, errUntrustedState + ": " + err.Error() + ", so the probe mounts nothing below it"
		}
	}
	table, err := p.read("proc/self/mountinfo")
	if err != nil {
		return false, needsService + ": the mount table could not be read (" + why(err) + ")"
	}
	m, found := mountHolding(parseMountinfo(table), state)
	if !found {
		return false, needsService + ": no mount of the mount table holds the state directory"
	}
	if strings.Contains(m.propagation, "shared:") {
		return false, needsService + ": the mount at " + printable(m.point) + ", which holds the state directory, is shared with other mount namespaces"
	}
	return true, ""
}

// realState returns the state directory with every symbolic link in it
// resolved. The directory may not exist yet: the part that does is resolved
// and the rest is added as it is written.
func (p *probe) realState() (string, error) {
	dir := p.home.State()
	var rest []string
	for {
		real, err := p.host.EvalSymlinks(dir)
		if err == nil {
			slices.Reverse(rest)
			return filepath.Join(append([]string{real}, rest...)...), nil
		}
		if !errors.Is(err, fs.ErrNotExist) || dir == "/" {
			return "", err
		}
		rest = append(rest, filepath.Base(dir))
		dir = filepath.Dir(dir)
	}
}

// mount is one line of a mountinfo file, as far as the probe reads it.
type mount struct {
	point       string // where it is mounted, unescaped
	options     string // the options of the mount
	propagation string // "shared:1", "master:2", or empty for a private mount
	fstype      string
	super       string // the options of the filesystem
}

// parseMountinfo reads the format of /proc/self/mountinfo: six fixed
// fields, optional fields, a hyphen, then the type, the source and the
// options of the filesystem.
func parseMountinfo(table string) []mount {
	var out []mount
	for _, line := range strings.Split(table, "\n") {
		left, right, found := strings.Cut(line, " - ")
		l, r := strings.Fields(left), strings.Fields(right)
		if !found || len(l) < 6 || len(r) < 2 {
			continue
		}
		m := mount{point: unescapeMount(l[4]), options: l[5], propagation: strings.Join(l[6:], " "), fstype: r[0]}
		if len(r) > 2 {
			m.super = r[2]
		}
		out = append(out, m)
	}
	return out
}

// unescapeMount undoes the octal escapes of a mountinfo field (\040 is a
// space).
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// mountAt returns the mount at exactly this point. Of several stacked
// there, the last line is the one on top.
func mountAt(table []mount, point string) (mount, bool) {
	for i := len(table) - 1; i >= 0; i-- {
		if table[i].point == point {
			return table[i], true
		}
	}
	return mount{}, false
}

// mountHolding returns the mount a path lives on: the one with the longest
// mount point at or above the path, and the topmost of those.
func mountHolding(table []mount, path string) (mount, bool) {
	best, found := mount{}, false
	for _, m := range table {
		under := m.point == "/" || path == m.point || strings.HasPrefix(path, m.point+"/")
		if under && len(m.point) >= len(best.point) {
			best, found = m, true
		}
	}
	return best, found
}

// OverlayOptions are the options every overlay of a sandbox is mounted
// with, and OverlayFlags the flags. The probe mounts with the same ones, so
// that its yes is about the mount a sandbox gets:
//
//   - index=off and metacopy=off keep the kernel from recording, in the
//     writable layer, facts about the lower layers that a later mount would
//     trust;
//   - redirect_dir=nofollow keeps a mount from following a redirect that a
//     sandbox wrote into its writable layer;
//   - xino=auto gives every file of the overlay the device of the overlay
//     when the kernel can. It is asked for and left to the kernel: it
//     decides what is possible when the layers are on several filesystems,
//     and no security property rests on its value, so the verdict does not
//     either.
//
// The package that mounts the overlays of the sessions pins the same
// strings and has its own reader of what the kernel reports; a test in a
// package that may import both should hold the two equal, and the reader
// there should be no stricter than JudgeOverlay for the options both judge.
const (
	OverlayOptions = "index=off,metacopy=off,redirect_dir=nofollow,xino=auto"
	OverlayFlags   = unix.MS_NOSUID | unix.MS_NODEV
)

// overlayDefault returns the value an overlay option has when a mount does
// not set it, from the parameters of the overlay module, and false when the
// parameter it depends on was not read.
func overlayDefault(option string, params map[string]string) (string, bool) {
	flag := func(name string) (on, ok bool) {
		v, ok := params[name]
		return v == "Y", ok && (v == "Y" || v == "N")
	}
	switch option {
	case "index", "metacopy":
		on, ok := flag(option)
		if on {
			return "on", ok
		}
		return "off", ok
	case "xino":
		on, ok := flag("xino_auto")
		if on {
			return "auto", ok
		}
		return "off", ok
	case "redirect_dir":
		redirect, ok1 := flag("redirect_dir")
		follow, ok2 := flag("redirect_always_follow")
		switch {
		case !ok1 || !ok2:
			return "", false
		case redirect:
			return "on", true
		case follow:
			return "follow", true
		}
		return "nofollow", true
	}
	return "", false
}

// JudgeOverlay reads what the kernel reported for the overlay the probe
// mounted. The answer is yes only if every pinned option that matters is in
// force.
//
// The kernel lists an overlay option only when its value differs from the
// default of the overlay module. An option that is listed must therefore
// have the value asked for, and one that is not listed must have it as the
// module's default: both are checked, and an option that is neither listed
// nor readable as a default is not taken on trust. The exception is xino,
// which is left to the kernel (see OverlayOptions): what the kernel reports
// for it is told in the detail and never makes the answer no or unknown.
//
// It is exported so that the package that mounts the overlays of the
// sessions, which reads the same report of the kernel, can hold its own
// reader to these verdicts in a test, on one table of read-backs.
func JudgeOverlay(rb MountReadBack) Check {
	const fix = fixOverlay
	flags := strings.Split(rb.MountOptions, ",")
	for _, want := range []string{"nosuid", "nodev"} {
		if !slices.Contains(flags, want) {
			return no(fix, "the overlay was mounted with %s and the kernel reports the mount without it (%s)", want, rb.MountOptions)
		}
	}
	reported := map[string]string{}
	for _, o := range strings.Split(rb.SuperOptions, ",") {
		if k, v, ok := strings.Cut(o, "="); ok {
			reported[k] = v
		}
	}
	var listed, defaults, unread, left []string
	for _, o := range strings.Split(OverlayOptions, ",") {
		k, want, _ := strings.Cut(o, "=")
		if k == "xino" {
			got, isListed := reported[k]
			def, readable := overlayDefault(k, rb.Defaults)
			if !isListed {
				got = def
			}
			switch {
			case !isListed && !readable:
				left = append(left, "xino=auto was asked for and the kernel decides")
			case got != want:
				left = append(left, "xino=auto was asked for and the kernel uses xino="+got)
			case isListed:
				listed = append(listed, o)
			default:
				defaults = append(defaults, o)
			}
			continue
		}
		if got, ok := reported[k]; ok {
			if got != want {
				return no(fix, "the overlay was mounted with %s and the kernel reports %s=%s", o, k, got)
			}
			listed = append(listed, o)
			continue
		}
		got, ok := overlayDefault(k, rb.Defaults)
		switch {
		case !ok:
			unread = append(unread, k)
		case got != want:
			return no(fix, "the overlay was mounted with %s; the kernel does not list the option, which means its default, and the default is %s=%s", o, k, got)
		default:
			defaults = append(defaults, o)
		}
	}
	if len(unread) > 0 {
		return unknown("", "the overlay mounted, but the kernel lists no value for %s and the default of the overlay module could not be read under /sys/module/overlay/parameters", strings.Join(unread, ", "))
	}
	detail := "an overlay mounts on the state filesystem with nosuid and nodev"
	if len(listed) > 0 {
		detail += "; the kernel reports " + strings.Join(listed, ", ")
	}
	if len(defaults) > 0 {
		detail += "; " + strings.Join(defaults, ", ") + " in force as the default of the overlay module"
	}
	if len(left) > 0 {
		detail += "; " + strings.Join(left, "; ")
	}
	return yes("%s", detail)
}

// errNotReady is the error of a trial that found the state directory not
// yet set up as a store. It is not a fact about the host: the check is
// Unknown.
var errNotReady = errors.New("the state directory is not set up yet")

const fixOverlay = "put the state directory (paths.state in the operator file) on a local filesystem that carries overlays, such as ext4 or xfs"

func (p *probe) checkOverlay(ctx context.Context) Check {
	if ok, reason := p.mayMount(); !ok {
		return unknown(unknownFix(reason), "%s", reason)
	}
	rb, err := p.host.MountOverlay(ctx, p.home.State())
	left, err := splitLeftover(err)
	var c Check
	switch {
	case errors.Is(err, errNotReady):
		c = unknown("", "%v", err)
	case err != nil && ctx.Err() != nil:
		c = unknown("", "the trial did not finish in time: %v", err)
	case err != nil:
		c = no(fixOverlay, "an overlay with the options %s does not work on the state directory: %v", OverlayOptions, err)
	default:
		c = JudgeOverlay(rb)
	}
	return withLeftover(c, left)
}

func (p *probe) checkTmpfsUpper(ctx context.Context) Check {
	if ok, reason := p.mayMount(); !ok {
		return unknown(unknownFix(reason), "%s", reason)
	}
	left, err := splitLeftover(p.host.MountTmpfsUpper(ctx, p.home.State()))
	var c Check
	switch {
	case errors.Is(err, errNotReady):
		c = unknown("", "%v", err)
	case err != nil && ctx.Err() != nil:
		c = unknown("", "the trial did not finish in time: %v", err)
	case err != nil:
		c = no("keep the writable layer on disk (storage.upper = \"disk\"), which needs no tmpfs", "an overlay whose writable layer is a size-capped tmpfs does not work here: %v", err)
	default:
		c = yes("an overlay whose writable layer is a tmpfs of a fixed size and inode count mounts, takes a write and deletes a file of a lower layer")
	}
	return withLeftover(c, left)
}

// splitLeftover separates what a trial left behind from what the trial
// itself ended with. The trial's own error is nil when it went through, and
// then what it found is still read.
func splitLeftover(err error) (left *leftoverError, trial error) {
	if errors.As(err, &left) {
		return left, left.trial
	}
	return nil, err
}

// withLeftover makes what a trial left behind the answer of its check: a
// mount that stays below the state directory, or a directory that stays in
// the store, is a failure of its own whatever the trial found, even when
// the deadline passed in the meantime, and the filesystem is not to blame
// for it. What the trial itself found is kept in the detail.
func withLeftover(c Check, left *leftoverError) Check {
	if left == nil {
		return c
	}
	return no(left.fix(), "the probe left something behind: %s (what the trial itself found: %s)", left.what, c.Detail)
}
