//go:build linux

package layers

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// unmountPatience is how long an unmount that the kernel refuses with
	// EBUSY is tried again, and unmountRetry the pause between two tries.
	// Right after the last process of a command is gone, the kernel may
	// still hold the mount for a moment.
	unmountPatience = 2 * time.Second
	unmountRetry    = 20 * time.Millisecond
)

// Mounted is the overlay of a Tree while it is mounted: the time of one
// command.
type Mounted struct {
	t       *Tree
	root    string
	options string
	done    bool
	// opened are the detached copies handed out by OpenRoot: each keeps the
	// overlay's superblock alive for as long as a descriptor of it is open,
	// so Unmount closes them.
	opened []*os.File
}

// options returns the option string of a mount with n lower layers, or
// ErrTooManyLayers when it would not fit in what mount(2) takes, which is
// one page, the terminating zero byte included.
//
// The lower layers are named by the links l/0, l/1, ... of the tree and not
// by their own paths: the string then depends on the number of layers only,
// its length is known before any link exists, and a layer's path may be as
// long as it likes and hold any character.
func (t *Tree) options(n int) (string, error) {
	fit := t.capacity()
	if n > fit {
		return "", fmt.Errorf("%w: the overlay would have %d lower layers and at most %d fit in the mount options of this kernel (%d bytes, with the directory %s); with the workspace layer and the base layer, that leaves room for %d image layers and snapshots together",
			ErrTooManyLayers, n, fit, t.page, strconv.Quote(t.dir), max(fit-t.fixedLowers(), 0))
	}
	return t.optionString(n), nil
}

// fixedLowers is the number of lower layers that are neither image layers
// nor snapshots.
func (t *Tree) fixedLowers() int {
	if t.cfg.Workspace != "" {
		return 2
	}
	return 1
}

func (t *Tree) optionString(n int) string {
	var b strings.Builder
	b.WriteString("lowerdir=")
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(t.link(i))
	}
	b.WriteString(",upperdir=" + t.path("rw", "upper") + ",workdir=" + t.path("rw", "work") + "," + pinned)
	return b.String()
}

// capacity returns the largest number of lower layers whose option string
// fits in a page with its terminating zero byte, and never more than the
// kernel's own bound.
func (t *Tree) capacity() int {
	// The length of the string with n layers, without building it.
	length := len(t.optionString(0))
	n := 0
	for n < overlayMaxLowers {
		next := length + len(t.link(n))
		if n > 0 {
			next++ // the colon
		}
		if next+1 > t.page {
			break
		}
		length = next
		n++
	}
	return n
}

// link is the path of the link that names the i-th lower layer.
func (t *Tree) link(i int) string { return t.path("l", strconv.Itoa(i)) }

// relink makes the links l/0 ... l/(n-1) point to the lower layers, and
// removes the links of a longer stack that was mounted before. Each link is
// created under another name and renamed into place.
func (t *Tree) relink(lowers []lower) error {
	tmp := t.path("l", "new")
	for i, l := range lowers {
		if cur, err := os.Readlink(t.link(i)); err == nil && cur == l.dir {
			continue
		}
		if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := t.h.symlink(l.dir, tmp); err != nil {
			return err
		}
		if err := t.h.rename(tmp, t.link(i)); err != nil {
			return err
		}
	}
	for i := len(lowers); i < t.links; i++ {
		if err := os.Remove(t.link(i)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	t.links = len(lowers)
	return nil
}

// Mount mounts the overlay at the root directory of the tree, for one
// command, and returns it. The caller unmounts it when the command is over.
//
// It refuses with ErrHostMountNamespace in the mount namespace of the host,
// and with ErrSharedMounts in a namespace whose mounts still share their
// events with it.
//
// The option string is built and measured before anything is changed: with
// ErrTooManyLayers nothing was touched. The mount has the flags nosuid and
// nodev, and the options index=off, metacopy=off, redirect_dir=nofollow and
// xino=auto, whatever the kernel's defaults. What the kernel then reports
// for the mount is read back from the mount table: if it contradicts what
// was asked, the overlay is unmounted again and Mount fails.
func (t *Tree) Mount(ctx context.Context) (*Mounted, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.atRest(); err != nil {
		return nil, fmt.Errorf("mount the layers: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("mount the layers: %w", err)
	}
	if err := t.requirePrivate(); err != nil {
		return nil, fmt.Errorf("mount the layers: %w", err)
	}
	lowers := t.lowers(t.head)
	opts, err := t.options(len(lowers))
	if err != nil {
		return nil, fmt.Errorf("mount the layers: %w", err)
	}
	if err := t.relink(lowers); err != nil {
		return nil, fmt.Errorf("mount the layers: name the lower layers: %w", err)
	}
	root := t.path("root")
	// nosuid: a set-id file that the sandbox planted in its root gives
	// nothing to a process outside the sandbox that got to run it. nodev: a
	// device node in a layer is a name, not a device.
	if err := t.h.mount("overlay", root, "overlay", unix.MS_NODEV|unix.MS_NOSUID, opts); err != nil {
		return nil, fmt.Errorf("mount the overlay of %d lower layers at %s: %w", len(lowers), strconv.Quote(root), err)
	}
	m := &Mounted{t: t, root: root}
	reported, err := t.reportedOptions(root)
	if err == nil {
		err = checkReported(reported)
	}
	if err != nil {
		err = fmt.Errorf("mount the layers: %w", err)
		if uerr := t.unmountPath(ctx, root); uerr != nil {
			// Something is mounted that should not be: nothing more may be
			// built on this tree.
			t.broken = err
			err = errors.Join(err, uerr)
		}
		return nil, err
	}
	m.options = reported
	t.mounted = m
	return m, nil
}

// reportedOptions reads the mount table of this process and returns what it
// says about the mount at root: the flags of the mount and the options of
// the overlay, joined by commas as /proc/mounts prints them, without the
// three options that name directories.
func (t *Tree) reportedOptions(root string) (string, error) {
	table, err := t.h.mountinfo()
	if err != nil {
		return "", fmt.Errorf("read the mount table: %w", err)
	}
	flags, super, fstype, ok := mountAt(string(table), root)
	if !ok {
		return "", fmt.Errorf("the mount table has no mount at %s right after it was mounted", strconv.Quote(root))
	}
	if fstype != "overlay" {
		return "", fmt.Errorf("the mount table says that %s is of type %q, not an overlay", strconv.Quote(root), fstype)
	}
	out := strings.Split(flags, ",")
	for i, o := range strings.Split(super, ",") {
		// The first is the read-write state of the filesystem, which the
		// flags of the mount said already.
		if i == 0 && (o == "rw" || o == "ro") {
			continue
		}
		key, _, _ := strings.Cut(o, "=")
		if key == "lowerdir" || key == "upperdir" || key == "workdir" || o == "" {
			continue
		}
		out = append(out, o)
	}
	return strings.Join(out, ","), nil
}

// mountAt finds the mount at exactly this point in the text of a mountinfo
// file and returns the flags of the mount, the options of its filesystem and
// its type. Of several mounts stacked on the point, the last line is the one
// on top.
func mountAt(table, point string) (flags, super, fstype string, ok bool) {
	for _, line := range strings.Split(table, "\n") {
		// "36 35 98:0 /root /mount/point flags [optional...] - type source super"
		left, right, found := strings.Cut(line, " - ")
		if !found {
			continue
		}
		l, r := strings.Fields(left), strings.Fields(right)
		if len(l) < 6 || len(r) < 1 || unescape(l[4]) != point {
			continue
		}
		flags, fstype, super, ok = l[5], r[0], "", true
		if len(r) > 2 {
			super = r[2]
		}
	}
	return flags, super, fstype, ok
}

// unescape undoes the octal escapes of mountinfo ("\040" for a space).
func unescape(s string) string {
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

// mountHolding finds the mount that holds the path in the text of a mountinfo
// file: the one with the longest mount point that is path or a directory
// above it. Of several mounts stacked on the same point, the last line is
// the one on top. It returns the mount point and the optional fields of the
// line ("shared:N", "master:N", "propagate_from:N", "unbindable").
func mountHolding(table, path string) (point string, optional []string, ok bool) {
	for _, line := range strings.Split(table, "\n") {
		left, _, found := strings.Cut(line, " - ")
		if !found {
			continue
		}
		l := strings.Fields(left)
		if len(l) < 6 {
			continue
		}
		mp := unescape(l[4])
		if mp != "/" && path != mp && !strings.HasPrefix(path, mp+"/") {
			continue
		}
		if !ok || len(mp) >= len(point) {
			point, optional, ok = mp, l[6:], true
		}
	}
	return point, optional, ok
}

// sharedGroups returns the peer groups ("shared:N" fields, as the numbers)
// of the mount that holds path.
func sharedGroups(table, path string) (point string, groups []string, ok bool) {
	point, optional, ok := mountHolding(table, path)
	for _, o := range optional {
		if n, isShared := strings.CutPrefix(o, "shared:"); isShared {
			groups = append(groups, n)
		}
	}
	return point, groups, ok
}

// allSharedGroups returns the peer groups of every mount of a table.
func allSharedGroups(table string) []string {
	var out []string
	for _, line := range strings.Split(table, "\n") {
		left, _, found := strings.Cut(line, " - ")
		if !found {
			continue
		}
		l := strings.Fields(left)
		if len(l) < 7 {
			continue
		}
		for _, o := range l[6:] {
			if n, isShared := strings.CutPrefix(o, "shared:"); isShared {
				out = append(out, n)
			}
		}
	}
	return out
}

// checkReported compares what the kernel reports for a mount with what was
// asked for.
//
// Invariant: no command runs on an overlay whose reported options contradict
// the pinned ones. The kernel prints an option of the overlay only when it
// differs from the kernel's own default, so an option that is absent is in
// force as asked; one that is printed with another value is not. The two
// flags of the mount are always printed when they are set.
func checkReported(reported string) error {
	have := map[string]string{}
	for _, o := range strings.Split(reported, ",") {
		key, value, _ := strings.Cut(o, "=")
		have[key] = value
	}
	var wrong []string
	for _, flag := range []string{"nosuid", "nodev"} {
		if _, ok := have[flag]; !ok {
			wrong = append(wrong, "the mount does not have "+flag)
		}
	}
	for _, want := range strings.Split(pinned, ",") {
		key, value, _ := strings.Cut(want, "=")
		if key == "xino" {
			continue // "auto" lets the kernel choose
		}
		if got, ok := have[key]; ok && got != value {
			wrong = append(wrong, fmt.Sprintf("%s is %q, not %q", key, got, value))
		}
	}
	if len(wrong) > 0 {
		return fmt.Errorf("the kernel reports %q for the overlay, which is not what was asked for: %s", reported, strings.Join(wrong, "; "))
	}
	return nil
}

// Root returns the directory the overlay is mounted on. It is inside the
// tree's directory, which only root can enter: a process that is not root
// in this mount namespace reaches the mount through OpenRoot.
func (m *Mounted) Root() string { return m.root }

// Options returns what the kernel reported for the mount right after it was
// made: the flags of the mount and the options of the overlay other than
// its directories, such as "rw,nosuid,nodev,relatime,redirect_dir=nofollow".
// It is the kernel's account of what is in force, for the record of the
// command. The kernel leaves out an overlay option that has its default
// value.
func (m *Mounted) Options() string { return m.options }

// OpenRoot returns a descriptor of a detached copy of the mount: the same
// overlay, attached nowhere. A process in another mount namespace that is
// handed the descriptor attaches it there with move_mount, without ever
// resolving a path of this namespace: that is how the first process of a
// sandbox, which is not root here and cannot enter the tree's directory,
// gets its root filesystem.
//
// A plain descriptor of the mounted directory would not do: it would name
// the mount of this namespace, which the kernel refuses to copy from
// another one. The caller closes the descriptor once the other process holds
// it; the copy lives as long as somebody has it attached or open. The copy is
// made private: it shares no mount events with the overlay it came from or
// with anything else. Unmount closes every descriptor that is still open
// here, so that a caller that forgot one does not keep the overlay alive.
func (m *Mounted) OpenRoot() (*os.File, error) {
	m.t.mu.Lock()
	defer m.t.mu.Unlock()
	if m.done {
		return nil, ErrNotMounted
	}
	f, err := m.t.h.openTree(m.root)
	if err != nil {
		return nil, fmt.Errorf("open a detached copy of the overlay at %s: %w", strconv.Quote(m.root), err)
	}
	m.opened = append(m.opened, f)
	return f, nil
}

// Unmount unmounts the overlay. An overlay that is not mounted any more is
// success, so Unmount is idempotent.
//
// Unmount does not know whether a command still uses the overlay, and must
// not be what finds out. The copy that a sandbox gets from OpenRoot is a
// mount of its own in another mount namespace: unmounting the original
// succeeds while sandbox processes run on the copy, and an EBUSY from the
// kernel says only that something in this namespace holds the original. The
// caller therefore ends the command first (Leaf.Kill of the cgroup package,
// which returns once the leaf holds no process) and only then unmounts,
// snapshots or restores. Until the processes are gone the layers are in use,
// and renaming or removing them under a live overlay would let late writes
// land in a frozen snapshot.
//
// The descriptors that OpenRoot returned and the caller did not close are
// closed first. While the kernel answers that the mount is busy the unmount
// is tried again for two seconds, or until ctx ends. If it is still busy
// then, the mount is detached: it leaves the namespace at once and the
// kernel takes it down when its last user lets go. That is reported as an
// error, and the tree is not usable after it: the detached overlay may still
// hold the writable layer, and a snapshot or a restore would rename it from
// under a live mount. Remove the session instead.
//
// A successful unmount of an overlay with nothing left on it makes the
// kernel write out the filesystem that holds the writable layer, as syncfs
// does: with the layer on disk that is the whole state filesystem, with
// everybody's unwritten data, and it can take a second after a command that
// wrote much. Callers answer whoever waits for the command before they
// unmount. If something still held the overlay, which a detach reports, that
// write-out happens when it lets go, not now.
func (m *Mounted) Unmount(ctx context.Context) error {
	m.t.mu.Lock()
	defer m.t.mu.Unlock()
	return m.t.unmountLocked(ctx, m)
}

func (t *Tree) unmountLocked(ctx context.Context, m *Mounted) error {
	if m.done {
		return nil
	}
	for _, f := range m.opened {
		f.Close() // already closed by the caller is fine
	}
	m.opened = nil
	err := t.unmountPath(ctx, m.root)
	var left *stillMounted
	if errors.As(err, &left) {
		// Nothing is known about what is mounted there now.
		t.broken = err
		return err
	}
	m.done = true
	if t.mounted == m {
		t.mounted = nil
	}
	if err != nil {
		// Detached: something still uses the overlay, and with it the
		// writable layer and the lower layers.
		t.broken = fmt.Errorf("the overlay was detached while it was in use, and may still be: %w", err)
	}
	return err
}

// stillMounted is the error of an unmount that left the mount in place.
type stillMounted struct {
	path string
	err  error
}

func (e *stillMounted) Error() string {
	return fmt.Sprintf("unmount %s: %v", strconv.Quote(e.path), e.err)
}

func (e *stillMounted) Unwrap() error { return e.err }

// unmountPath unmounts what is mounted at path, as Unmount describes. A
// path nothing is mounted on is success. The error is a *stillMounted when
// the mount is still there, and any other error when it was detached.
func (t *Tree) unmountPath(ctx context.Context, path string) error {
	start := time.Now()
	end := start.Add(t.patience)
	for {
		err := t.h.unmount(path, 0)
		switch {
		case err == nil:
			return nil
		case errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOENT):
			return nil // not a mount point: unmounted already
		case errors.Is(err, unix.EINTR):
			continue
		case !errors.Is(err, unix.EBUSY):
			return &stillMounted{path, err}
		}
		if ctx.Err() != nil || !time.Now().Before(end) {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(t.retry):
		}
	}
	if err := t.h.unmount(path, unix.MNT_DETACH); err != nil && !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOENT) {
		return &stillMounted{path, fmt.Errorf("it stayed busy, and could not be detached either: %w", err)}
	}
	return fmt.Errorf("unmount %s: the mount was still busy after %v and was detached: it left this mount namespace and lives on until whatever uses it lets go",
		strconv.Quote(path), time.Since(start).Round(time.Millisecond))
}
