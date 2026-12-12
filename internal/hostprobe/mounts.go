package hostprobe

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/layout"
)

// The two trials that mount: the real answers of machine.MountOverlay and
// machine.MountTmpfsUpper. They need root, and the checks call them only where
// mayMount allows it. Everything they create is inside one scratch
// directory under the state directory, and is undone on every way out.

// scratchPrefix begins the name of every scratch directory of the probe. A
// session directory is named after an identifier and never begins with a
// dot, so the two cannot be taken for each other.
const scratchPrefix = ".hostprobe-"

// staleAfter is the age from which a scratch directory is taken for the
// rest of a probe that was killed. A check lasts seconds.
const staleAfter = time.Hour

// scratch is the directory of one trial and the mounts made inside it.
type scratch struct {
	dir    string
	mounts []string // mount points, in the order they were mounted
}

// newScratch creates the directory of a trial inside the state directory.
//
// The state directory must already be marked as the state store: a store
// that is not marked yet is judged by what it holds (layout.Ensure), and a
// directory of the probe found there, even for the length of a check, would
// make it look like something sandmeter did not write. The service marks
// its stores before it probes.
func newScratch(stateDir string) (*scratch, error) {
	found, err := layout.ReadFormat(stateDir, layout.StoreState)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errNotReady, err)
	}
	if found != layout.CurrentFormat(layout.StoreState) {
		return nil, fmt.Errorf("%w: %s is not marked as the state store of this version; the root service does that when it starts", errNotReady, stateDir)
	}
	sweepStale(stateDir, time.Now())
	dir, err := os.MkdirTemp(stateDir, scratchPrefix+"*")
	if err != nil {
		return nil, fmt.Errorf("create a scratch directory in %s: %w", stateDir, err)
	}
	// The mount table names a mount point by its real path.
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	return &scratch{dir: dir}, nil
}

func (s *scratch) path(name string) string { return filepath.Join(s.dir, name) }

func (s *scratch) mkdir(names ...string) error {
	for _, name := range names {
		if err := os.Mkdir(s.path(name), 0o700); err != nil {
			return err
		}
	}
	return nil
}

// mount mounts inside the scratch directory and remembers the mount point.
func (s *scratch) mount(source, name, fstype, data string) error {
	target := s.path(name)
	if err := unix.Mount(source, target, fstype, OverlayFlags, data); err != nil {
		return fmt.Errorf("mount %s: %s (%v)", fstype, errnoName(err), err)
	}
	s.mounts = append(s.mounts, target)
	return nil
}

// leftoverError is what a trial returns when it could not undo itself: a
// mount that would not go, or a directory that would not be removed. It is
// a problem of its own, whatever the trial found: the check reports it as a
// failure with its own fix, and still judges what the trial saw.
type leftoverError struct {
	// trial is what the trial itself ended with: nil when it went through,
	// so that what it found is still read.
	trial error
	// what says what was left, and dir is the scratch directory it was left
	// in.
	what string
	dir  string
}

func (e *leftoverError) Error() string {
	msg := "the probe left something behind: " + e.what + "; unmount it and remove " + e.dir
	if e.trial != nil {
		msg += " (before that, the trial ended with: " + e.trial.Error() + ")"
	}
	return msg
}

// Unwrap returns the error of the trial, so that errors.Is sees through it.
func (e *leftoverError) Unwrap() error { return e.trial }

// fix is the line that tells the operator what to do about it.
func (e *leftoverError) fix() string {
	return "unmount what is listed and remove " + e.dir + ", then run the check again"
}

// undo runs the cleanup of a trial and folds what it leaves behind into the
// error the trial is returning.
func (s *scratch) undo(err error) error {
	if left := s.close(); left != nil {
		left.trial = err
		return left
	}
	return err
}

// close undoes the trial: the mounts, last first, then the directory. It
// returns an error when anything is left behind, and the error says what.
func (s *scratch) close() *leftoverError {
	var left []string
	for i := len(s.mounts) - 1; i >= 0; i-- {
		if err := unmount(s.mounts[i]); err != nil {
			left = append(left, fmt.Sprintf("%s is still mounted (%s)", s.mounts[i], errnoName(err)))
		}
	}
	// The mount table has the last word: nothing of the probe may be in it.
	if table, err := os.ReadFile("/proc/self/mountinfo"); err == nil {
		for _, m := range parseMountinfo(string(table)) {
			if m.point == s.dir || strings.HasPrefix(m.point, s.dir+"/") {
				left = append(left, m.point+" is in the mount table")
			}
		}
	}
	if len(left) > 0 {
		// The directory is left alone: removing it would reach into what is
		// mounted there.
		return &leftoverError{what: strings.Join(left, "; "), dir: s.dir}
	}
	// Everything below is what this trial created, in a directory only root
	// can write to.
	if err := os.RemoveAll(s.dir); err != nil {
		return &leftoverError{what: "its scratch directory could not be removed (" + why(err) + ")", dir: s.dir}
	}
	return nil
}

// unmount unmounts one mount point. A mount that is busy is given a moment,
// then detached: the trial is over and nothing of it may stay in the mount
// table.
func unmount(target string) error {
	var err error
	for range 20 {
		if err = unix.Unmount(target, 0); err != unix.EBUSY {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err == unix.EBUSY {
		err = unix.Unmount(target, unix.MNT_DETACH)
	}
	if err == unix.EINVAL {
		// Not a mount point: there is nothing to undo.
		return nil
	}
	return err
}

// scratchShape lists everything a trial can leave in its scratch directory,
// deepest first.
var scratchShape = []string{
	"merged", "work/work", "work", "upper", "lower2", "lower1",
	"lower/seed", "lower", "tmp/upper", "tmp/work/work", "tmp/work", "tmp", "",
}

// sweepStale removes what a probe that was killed left in the state
// directory: scratch directories older than staleAfter. It unlinks the
// names a trial creates and nothing else, never follows a link and never
// descends: a directory that holds anything unexpected stays where it is.
// A killed probe leaves no mount, because its mount namespace went with it.
func sweepStale(stateDir string, now time.Time) {
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), scratchPrefix) {
			continue
		}
		info, err := e.Info()
		if err != nil || now.Sub(info.ModTime()) < staleAfter {
			continue
		}
		for _, name := range scratchShape {
			_ = os.Remove(filepath.Join(stateDir, e.Name(), name))
		}
	}
}

// overlayParams reads the defaults of the overlay module. They exist once
// the module is loaded, which a successful mount has seen to.
func overlayParams() map[string]string {
	params := map[string]string{}
	for _, name := range []string{"index", "metacopy", "redirect_dir", "redirect_always_follow", "xino_auto"} {
		if b, err := os.ReadFile("/sys/module/overlay/parameters/" + name); err == nil {
			params[name] = strings.TrimSpace(string(b))
		}
	}
	return params
}

// realMountOverlay mounts an overlay of two empty lower layers, with its
// writable layer on the state filesystem, and returns what the kernel
// reports for it.
func realMountOverlay(ctx context.Context, stateDir string) (rb MountReadBack, err error) {
	s, err := newScratch(stateDir)
	if err != nil {
		return rb, err
	}
	defer func() { err = s.undo(err) }()

	if err := s.mkdir("lower1", "lower2", "upper", "work", "merged"); err != nil {
		return rb, err
	}
	if err := ctx.Err(); err != nil {
		return rb, err
	}
	data := "lowerdir=" + s.path("lower1") + ":" + s.path("lower2") +
		",upperdir=" + s.path("upper") + ",workdir=" + s.path("work") + "," + OverlayOptions
	if err := s.mount("overlay", "merged", "overlay", data); err != nil {
		return rb, err
	}
	table, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return rb, fmt.Errorf("read the mount table back: %w", err)
	}
	m, found := mountAt(parseMountinfo(string(table)), s.path("merged"))
	if !found || m.fstype != "overlay" {
		return rb, fmt.Errorf("the overlay mounted at %s is not in /proc/self/mountinfo", s.path("merged"))
	}
	return MountReadBack{MountOptions: m.options, SuperOptions: m.super, Defaults: overlayParams()}, nil
}

// realMountTmpfsUpper mounts a small tmpfs, an overlay whose writable layer
// is on it, and then does through the overlay what a command does: it
// writes a new file, and deletes a file that a lower layer holds, which
// makes the kernel record the deletion on the tmpfs.
func realMountTmpfsUpper(ctx context.Context, stateDir string) (err error) {
	s, err := newScratch(stateDir)
	if err != nil {
		return err
	}
	defer func() { err = s.undo(err) }()

	if err := s.mkdir("lower", "tmp", "merged"); err != nil {
		return err
	}
	if err := os.WriteFile(s.path("lower/seed"), []byte("lower\n"), 0o600); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.mount("tmpfs", "tmp", "tmpfs", "size=1m,nr_inodes=64,mode=0700"); err != nil {
		return err
	}
	if err := s.mkdir("tmp/upper", "tmp/work"); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	data := "lowerdir=" + s.path("lower") + ",upperdir=" + s.path("tmp/upper") + ",workdir=" + s.path("tmp/work") + "," + OverlayOptions
	if err := s.mount("overlay", "merged", "overlay", data); err != nil {
		return err
	}

	if err := os.WriteFile(s.path("merged/new"), []byte("written through the overlay\n"), 0o600); err != nil {
		return fmt.Errorf("write a file through the overlay: %w", err)
	}
	if _, err := os.Lstat(s.path("tmp/upper/new")); err != nil {
		return fmt.Errorf("the file written through the overlay is not on the tmpfs: %w", err)
	}
	if err := os.Remove(s.path("merged/new")); err != nil {
		return fmt.Errorf("delete the file written through the overlay: %w", err)
	}
	if err := os.Remove(s.path("merged/seed")); err != nil {
		return fmt.Errorf("delete a file of the lower layer through the overlay: %w", err)
	}
	if _, err := os.Lstat(s.path("merged/seed")); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("the file of the lower layer is still seen after its deletion (%v)", err)
	}
	if _, err := os.Lstat(s.path("tmp/upper/seed")); err != nil {
		return fmt.Errorf("the deletion was not recorded on the tmpfs: %w", err)
	}
	return nil
}
