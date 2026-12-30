//go:build linux

// Package reclaim removes from the host what sandboxes left there whose
// process was killed: processes, cgroups, mounts, named network namespaces,
// links, nftables tables and directories.
//
// A sandbox and a network belong to whoever holds the claim on them (package
// claim). Nothing is touched before its claim could be taken over, which the
// kernel allows only once the owner is gone, so a sweep is safe beside live
// sandboxes and beside another sweep. The claim goes last: a sweep that is
// interrupted, or that could not remove something, is finished by the next.
//
// It knows the names that internal/backend/native, internal/backend/gvisor
// and internal/layers give to what they make on the host. It sees only the
// mounts of its own mount namespace: those of an owner that had one to itself
// went with it.
package reclaim

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/cgroup"
	"github.com/camilbenameur/sandmeter/internal/claim"
	"github.com/camilbenameur/sandmeter/internal/fsx"
	"github.com/camilbenameur/sandmeter/internal/vnet"
)

// killTime is how long the processes of one command are given to be gone.
const killTime = 5 * time.Second

var (
	sandboxID = regexp.MustCompile(`^g?[0-9a-f]{12}$`)
	// execSuffix follows the id of a sandbox in the name of what one of its
	// commands has.
	execSuffix = regexp.MustCompile(`^-[0-9]+$`)
)

// Report is what a sweep did.
type Report struct {
	// Sandboxes and Networks are what it removed, by id and by index.
	Sandboxes []string
	Networks  []int
	// Unknown are the paths it left alone because nothing says whether they
	// are in use: earlier builds from source did not record it.
	Unknown []string
}

// Sweep removes what dead sandboxes left on this host. The report is valid
// also when there is an error, which says what could not be removed.
func Sweep(ctx context.Context) (Report, error) {
	s := sweeper{
		stateDir:     "/run/sandmeter",
		cgroupParent: cgroup.DefaultParent,
		netnsDir:     "/run/netns",
		removeGroup: func(ctx context.Context, path string) error {
			ctx, cancel := context.WithTimeout(ctx, killTime)
			defer cancel()
			return (&cgroup.Group{Path: path}).Remove(ctx)
		},
		detach:   detach,
		networks: vnet.Reclaim,
	}
	return s.sweep(ctx)
}

// sweeper is one sweep, with where it looks and what it asks of the kernel.
// The tests replace both.
type sweeper struct {
	stateDir, cgroupParent, netnsDir string

	// removeGroup ends the processes of a cgroup and removes it, detach
	// unmounts whatever is mounted on a path.
	removeGroup func(ctx context.Context, path string) error
	detach      func(path string) error
	networks    func(ctx context.Context, stateDir string) ([]int, []string, error)
}

func (s sweeper) sweep(ctx context.Context) (Report, error) {
	var r Report
	names, err := list(s.stateDir)
	if err != nil {
		return r, err
	}
	var locks, ids []string
	for _, name := range names {
		if id, ok := strings.CutSuffix(name, ".lock"); ok && sandboxID.MatchString(id) {
			locks = append(locks, filepath.Join(s.stateDir, name))
		} else if sandboxID.MatchString(name) {
			ids = append(ids, name)
		}
	}
	removed, unknown, sandboxErr := claim.Collect(locks, func(path string) error {
		id := idOf(path)
		if err := s.removeSandbox(ctx, id); err != nil {
			return fmt.Errorf("sandbox %s: %w", id, err)
		}
		return nil
	})
	for _, path := range removed {
		r.Sandboxes = append(r.Sandboxes, idOf(path))
	}
	r.Unknown = unknown
	for _, id := range ids {
		if s.unclaimed(id) {
			r.Unknown = append(r.Unknown, filepath.Join(s.stateDir, id))
		}
	}
	// After the sandboxes, whose processes are gone by now.
	var networkErr error
	r.Networks, unknown, networkErr = s.networks(ctx, s.stateDir)
	r.Unknown = append(r.Unknown, unknown...)
	return r, errors.Join(sandboxErr, networkErr, s.releaseRuntime())
}

func idOf(lock string) string { return strings.TrimSuffix(filepath.Base(lock), ".lock") }

// unclaimed reports whether the directory of the sandbox id, which was there
// when the state directory was listed, has no claim. The claim is looked for
// first: a sandbox that is stopped at this moment has already lost its
// directory when its claim goes.
func (s sweeper) unclaimed(id string) bool {
	_, err := os.Lstat(filepath.Join(s.stateDir, id+".lock"))
	if !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	_, err = os.Lstat(filepath.Join(s.stateDir, id))
	return err == nil
}

// removeSandbox removes all that the sandbox id has on the host but its
// networks. It stops at the first step that fails.
//
// Invariant: the caller holds the claim on id.
func (s sweeper) removeSandbox(ctx context.Context, id string) error {
	ofExec := func(prefix string) func(string) bool {
		return func(name string) bool {
			rest, ok := strings.CutPrefix(name, prefix+id)
			return ok && execSuffix.MatchString(rest)
		}
	}
	// The processes first: nothing else goes while one could still use it.
	// They are found by the group they are in, never by a process id.
	err := each(s.cgroupParent, ofExec(""), func(path string) error { return s.removeGroup(ctx, path) })
	if err != nil {
		return err
	}
	if err := s.detach(filepath.Join(s.stateDir, id, "merged")); err != nil {
		return err
	}
	err = each(s.netnsDir, ofExec("sandmeter-"), func(path string) error {
		return errors.Join(s.detach(path), os.Remove(path))
	})
	if err != nil {
		return err
	}
	// The files that runsc keeps for a container begin with its name, and the
	// name of its control socket is "runsc-", the container and ".sock".
	ofContainer := func(name string) bool {
		return strings.HasPrefix(strings.TrimPrefix(name, "runsc-"), id+"-")
	}
	err = each(filepath.Join(s.stateDir, "runsc"), ofContainer, os.Remove)
	if err != nil {
		return err
	}
	return s.removeTree(ctx, id)
}

func (s sweeper) removeTree(ctx context.Context, name string) error {
	dir, err := os.Open(s.stateDir)
	if err != nil {
		return err
	}
	defer dir.Close()
	return fsx.RemoveTree(ctx, dir, name)
}

// releaseRuntime unmounts the empty network namespace that runsc keeps
// mounted for all its sandboxes, once the last of them is gone.
func (s sweeper) releaseRuntime() error {
	names, err := list(s.stateDir)
	if err != nil {
		return err
	}
	for _, name := range names {
		if strings.HasPrefix(name, "g") && sandboxID.MatchString(strings.TrimSuffix(name, ".lock")) {
			return nil
		}
	}
	return s.detach(filepath.Join(s.stateDir, "runsc", "null-netns"))
}

// each calls do with the path of every entry of dir that match accepts.
func each(dir string, match func(name string) bool, do func(path string) error) error {
	names, err := list(dir)
	errs := []error{err}
	for _, name := range names {
		if match(name) {
			errs = append(errs, do(filepath.Join(dir, name)))
		}
	}
	return errors.Join(errs...)
}

// list returns the names in dir, none when dir does not exist.
func list(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names, err
}

// detach unmounts path until nothing is mounted there: a path can be mounted
// more than once.
func detach(path string) error {
	for {
		err := unix.Unmount(path, unix.MNT_DETACH|unix.UMOUNT_NOFOLLOW)
		switch {
		case errors.Is(err, unix.EINVAL), errors.Is(err, unix.ENOENT):
			return nil
		case err != nil:
			return fmt.Errorf("unmount %s: %w", path, err)
		}
	}
}
