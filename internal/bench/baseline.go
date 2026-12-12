package bench

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// BaselineDescription says, for the rendered record and the command's help,
// what the overhead ratios compare against.
const BaselineDescription = "the same script, run by the image's own shell, in a child process that has a new user namespace " +
	"(root inside is mapped to the unprivileged ids the sandbox uses), a private mount namespace and a root directory made " +
	"there from the image's layers, and nothing else of a sandbox: no pid, network or cgroup namespace, no resource limit, " +
	"no system call filter. It pays for a process and an overlay mount, not for isolation. It never runs as root of the host."

// BaselineArg is the first argument of the baseline's child process. A
// program that runs a Baseline calls BaselineMain at the top of its main.
const BaselineArg = "__bench-baseline"

// baselineHandshake is the descriptor on which the child receives its
// instructions from the parent.
const baselineHandshake = 3

// Baseline runs workloads outside the sandbox, as the reference the
// overhead ratios are measured against.
//
// The scripts are run by the shell of the image, which is code that the
// benchmark did not write. The invariant of this type is that such code
// never runs as root of the host: it runs in a child that was moved into a
// new user namespace, under ids that are unprivileged on the host, and the
// child is released only after the kernel has been asked, from outside,
// under which ids it runs (see check).
type Baseline struct {
	// Layers are the directories of the image's layers, bottom layer first.
	Layers []string
	// IDBase is the host id that root of the child is mapped to, with
	// IDCount ids from there, when the caller is root: the ids the image's
	// layers were extracted with. A caller that is not root can map only
	// itself: its own id becomes root of the child and these are ignored.
	IDBase, IDCount uint32
	// Root, when set, is a directory used as the child's root as it is, in
	// place of an overlay of Layers. It is for tests.
	Root string

	// scratch holds the writable layer, on the filesystem under test.
	scratch string
	// mountDir is the directory the child mounts its root on. Unlike
	// scratch it must be reachable by path under the child's ids.
	mountDir string
}

// BaselineProof is what the kernel said about a baseline child, read from
// the host before the child was allowed to run anything.
type BaselineProof struct {
	// HostUID and HostGID are the child's real ids as the host sees them.
	HostUID int `json:"host_uid"`
	HostGID int `json:"host_gid"`
	// UIDMap is the child's uid map: inside id, host id, count.
	UIDMap string `json:"uid_map"`
}

// BaselineRun is the outcome of one script.
type BaselineRun struct {
	// Wall is the wall time from starting the child to its exit.
	Wall   time.Duration
	Output []byte
	Proof  BaselineProof
}

// NewBaseline prepares a baseline whose writable layer lives in a new
// directory under scratchParent, which decides the filesystem the I/O
// workload writes to. seedBytes of zeros are written to /workspace/seed of
// that layer, for the I/O workload to copy. Close removes everything.
func NewBaseline(layers []string, idBase, idCount uint32, scratchParent string, seedBytes int64) (*Baseline, error) {
	b := &Baseline{Layers: layers, IDBase: idBase, IDCount: idCount}
	if len(layers) == 0 {
		return nil, errors.New("baseline: the image has no layers to make a root from")
	}
	var err error
	if b.scratch, err = os.MkdirTemp(scratchParent, "bench-baseline-"); err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	fail := func(err error) (*Baseline, error) {
		return nil, errors.Join(fmt.Errorf("baseline: %w", err), b.Close())
	}
	if b.mountDir, err = os.MkdirTemp("", "sandmeter-bench-baseline-"); err != nil {
		return fail(err)
	}
	// The child reaches its mount point by path, under ids that own nothing
	// on the host: search permission for everyone, and nothing to list.
	if err := os.Chmod(b.mountDir, 0o711); err != nil {
		return fail(err)
	}
	owner := os.Getuid()
	if owner == 0 {
		owner = int(idBase)
	}
	for _, dir := range []string{filepath.Join(b.mountDir, "root"), b.upper(), b.work(), filepath.Join(b.upper(), "workspace")} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			return fail(err)
		}
		if err := os.Chown(dir, owner, owner); err != nil {
			return fail(err)
		}
	}
	if seedBytes > 0 {
		seed := filepath.Join(b.upper(), "workspace", "seed")
		if err := writeZeros(seed, seedBytes); err != nil {
			return fail(err)
		}
		if err := os.Chown(seed, owner, owner); err != nil {
			return fail(err)
		}
	}
	return b, nil
}

func (b *Baseline) upper() string { return filepath.Join(b.scratch, "upper") }
func (b *Baseline) work() string  { return filepath.Join(b.scratch, "work") }

// Close removes what NewBaseline created.
func (b *Baseline) Close() error {
	var errs []error
	for _, dir := range []string{b.scratch, b.mountDir} {
		if dir != "" {
			errs = append(errs, os.RemoveAll(dir))
		}
	}
	return errors.Join(errs...)
}

// writeZeros writes n zero bytes to a new file. They are written, not left
// as a hole, so that copying the file reads as much from the disk as
// copying a file that a command filled.
func writeZeros(path string, n int64) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	block := make([]byte, 1<<20)
	for n > 0 {
		chunk := min(n, int64(len(block)))
		if _, err := f.Write(block[:chunk]); err != nil {
			return errors.Join(err, f.Close())
		}
		n -= chunk
	}
	return errors.Join(f.Sync(), f.Close())
}

// childConfig is what the parent sends the child once it has checked it.
type childConfig struct {
	// Root is a ready root directory; when empty the child makes one on
	// Mount, from RootFD or from the directories below.
	Root  string `json:"root,omitempty"`
	Mount string `json:"mount,omitempty"`
	// RootFD is the descriptor of an overlay that the parent mounted and
	// did not attach anywhere (a detached mount), for the child to attach
	// on Mount. A child that is root of its namespace cannot make the mount
	// itself: the directories of the layers are below ones that its ids
	// cannot enter, and a descriptor opened by the parent names a mount of
	// the parent's namespace, which the kernel does not accept as the layer
	// of an overlay mounted in another one.
	RootFD int `json:"root_fd,omitempty"`
	// Lowers, top layer first, Upper and Work are the directories of an
	// overlay that the child mounts itself, as the user that it is mapped
	// to: the way to have one without privilege.
	Lowers []string `json:"lowers,omitempty"`
	Upper  string   `json:"upper,omitempty"`
	Work   string   `json:"work,omitempty"`
	// Files is the number of descriptors the parent handed over after the
	// handshake.
	Files int `json:"files,omitempty"`
	// Script is run with /bin/sh -c inside the root.
	Script string `json:"script"`
}

// mountOverlay mounts the overlay of the baseline in the namespace of the
// caller without attaching it anywhere, and returns its descriptor. The
// layers are named top first, as the kernel wants them.
func (b *Baseline) mountOverlay() (*os.File, error) {
	lowers := make([]string, 0, len(b.Layers))
	for i := len(b.Layers) - 1; i >= 0; i-- {
		lowers = append(lowers, b.Layers[i])
	}
	fsfd, err := unix.Fsopen("overlay", unix.FSOPEN_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("fsopen overlay: %w", err)
	}
	defer unix.Close(fsfd)
	for _, kv := range [][2]string{
		{"lowerdir", strings.Join(lowers, ":")},
		{"upperdir", b.upper()},
		{"workdir", b.work()},
	} {
		if err := unix.FsconfigSetString(fsfd, kv[0], kv[1]); err != nil {
			return nil, fmt.Errorf("set %s of the overlay: %w", kv[0], err)
		}
	}
	if err := unix.FsconfigCreate(fsfd); err != nil {
		return nil, fmt.Errorf("mount the overlay of %d image layers: %w", len(b.Layers), err)
	}
	mfd, err := unix.Fsmount(fsfd, unix.FSMOUNT_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("fsmount the overlay: %w", err)
	}
	return os.NewFile(uintptr(mfd), "baseline-overlay"), nil
}

// Run runs script with the image's shell in a baseline child and waits for
// it. The error of a script that exits with a status other than zero holds
// its output.
func (b *Baseline) Run(ctx context.Context, script string) (BaselineRun, error) {
	var run BaselineRun
	uids, gids, root, err := b.idMaps()
	if err != nil {
		return run, err
	}
	hsRead, hsWrite, err := os.Pipe()
	if err != nil {
		return run, err
	}
	defer hsWrite.Close()
	files := []*os.File{hsRead}
	defer func() {
		for _, f := range files {
			f.Close()
		}
	}()
	cfg := childConfig{Root: b.Root, Script: script}
	// The time of the overlay is part of what the baseline costs, wherever
	// it is mounted: the clock starts before it.
	start := time.Now()
	if b.Root == "" {
		cfg.Mount = filepath.Join(b.mountDir, "root")
		if root {
			ov, err := b.mountOverlay()
			if err != nil {
				return run, fmt.Errorf("baseline: %w", err)
			}
			files = append(files, ov)
			cfg.RootFD = baselineHandshake + len(files) - 1
		} else {
			for i := len(b.Layers) - 1; i >= 0; i-- {
				cfg.Lowers = append(cfg.Lowers, b.Layers[i])
			}
			cfg.Upper, cfg.Work = b.upper(), b.work()
		}
	}
	cfg.Files = len(files)
	msg, err := json.Marshal(cfg)
	if err != nil {
		return run, err
	}

	// The child is this same program, found through /proc/self/exe so that
	// no directory on the way to it has to be open to the child's ids.
	cmd := exec.CommandContext(ctx, "/proc/self/exe", BaselineArg)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.ExtraFiles = files
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:                 unix.CLONE_NEWUSER | unix.CLONE_NEWNS,
		UidMappings:                uids,
		GidMappings:                gids,
		GidMappingsEnableSetgroups: root,
		Setpgid:                    true,
	}
	if root {
		// Become root of the new namespace and drop every supplementary
		// group: the groups of the host's root would otherwise follow the
		// child, unmapped but real.
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: 0, Gid: 0}
	}
	// The script may start processes of its own: the whole group goes with
	// the context.
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second

	if err := cmd.Start(); err != nil {
		return run, fmt.Errorf("baseline: start a child in a new user namespace: %w", err)
	}
	// The child now waits for its instructions. Nothing of the image has
	// run: this is the moment to ask the kernel who the child is.
	run.Proof, err = check(cmd.Process.Pid)
	if err != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
		return run, err
	}
	_, werr := hsWrite.Write(msg)
	werr = errors.Join(werr, hsWrite.Close())
	err = cmd.Wait()
	run.Wall = time.Since(start)
	run.Output = out.Bytes()
	if werr != nil {
		return run, fmt.Errorf("baseline: instruct the child: %w", werr)
	}
	if err != nil {
		return run, fmt.Errorf("baseline: %w: %s", err, clip(strings.TrimSpace(out.String()), 500))
	}
	return run, nil
}

// idMaps returns the id maps of the child, and whether the caller is root.
func (b *Baseline) idMaps() (uids, gids []syscall.SysProcIDMap, root bool, err error) {
	if os.Geteuid() != 0 {
		// Without privilege a process can map exactly one id: its own.
		return []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
			[]syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}}, false, nil
	}
	if b.IDBase == 0 || b.IDCount == 0 {
		return nil, nil, true, errors.New("baseline: refusing to map root of the child to root of the host: the id base is not set")
	}
	m := []syscall.SysProcIDMap{{ContainerID: 0, HostID: int(b.IDBase), Size: int(b.IDCount)}}
	return m, m, true, nil
}

// check reads, from the host side, the identity of the baseline child, and
// refuses a child that is root of the host in any respect.
//
// This is where the invariant of Baseline is enforced: the child has run
// nothing but this program so far and is blocked on the handshake, so a
// refusal here means that no code of the image ever ran. Every one of the
// child's ids on the host must differ from 0, no supplementary group may be
// group 0, and its uid map must not be the one of the initial namespace.
func check(pid int) (BaselineProof, error) {
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return BaselineProof{}, fmt.Errorf("baseline: refusing to run the image's shell: the identity of the child cannot be read: %w", err)
	}
	uidMap, err := os.ReadFile(fmt.Sprintf("/proc/%d/uid_map", pid))
	if err != nil {
		return BaselineProof{}, fmt.Errorf("baseline: refusing to run the image's shell: the uid map of the child cannot be read: %w", err)
	}
	return checkIdentity(string(status), string(uidMap))
}

// checkIdentity judges the content of a process's status and uid_map files,
// as the host shows them.
func checkIdentity(status, uidMap string) (BaselineProof, error) {
	var proof BaselineProof
	refuse := func(why string) (BaselineProof, error) {
		return proof, fmt.Errorf("baseline: refusing to run the image's shell: %s", why)
	}
	proof.UIDMap = strings.Join(strings.Fields(uidMap), " ")
	seenUID, seenGID := false, false
	for _, line := range strings.Split(status, "\n") {
		key, value, _ := strings.Cut(line, ":")
		ids, err := atois(strings.Fields(value))
		switch key {
		case "Uid", "Gid":
			if err != nil || len(ids) != 4 {
				return refuse("unreadable " + key + " line in the child's status")
			}
			for _, id := range ids {
				if id == 0 {
					return refuse(fmt.Sprintf("the child has %s 0 on the host (%s)", strings.ToLower(key), strings.TrimSpace(value)))
				}
			}
			if key == "Uid" {
				proof.HostUID, seenUID = ids[0], true
			} else {
				proof.HostGID, seenGID = ids[0], true
			}
		case "Groups":
			if err != nil {
				return refuse("unreadable Groups line in the child's status")
			}
			for _, id := range ids {
				if id == 0 {
					return refuse("the child kept group 0 of the host as a supplementary group")
				}
			}
		}
	}
	if !seenUID || !seenGID {
		return refuse("the child's status does not give its ids")
	}
	if fields := strings.Fields(proof.UIDMap); len(fields) != 3 || (fields[0] == "0" && fields[1] == "0") {
		return refuse(fmt.Sprintf("the child's uid map is %q: root inside is root of the host", proof.UIDMap))
	}
	return proof, nil
}

func atois(fields []string) ([]int, error) {
	out := make([]int, len(fields))
	for i, f := range fields {
		n, err := strconv.Atoi(f)
		if err != nil {
			return nil, err
		}
		out[i] = n
	}
	return out, nil
}

// BaselineMain is the child side of Baseline. A program that runs a
// Baseline calls it first thing in main: it returns at once unless the
// program was started as the baseline's child, and never returns when it
// was.
//
// The child waits for its instructions on the handshake descriptor, makes
// its mounts private, mounts the root from the image's layers, changes root
// into it and executes the image's shell with the script.
func BaselineMain() {
	if len(os.Args) != 2 || os.Args[1] != BaselineArg {
		return
	}
	err := baselineChild()
	// baselineChild returns only when it failed: on success the process is
	// the shell by now.
	fmt.Fprintln(os.Stderr, "baseline child:", err)
	os.Exit(125)
}

func baselineChild() error {
	// The entry point is not for people: without a parent that holds the
	// other end of the handshake there is nothing to do.
	var st unix.Stat_t
	if err := unix.Fstat(baselineHandshake, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFIFO {
		return errors.New("this is an internal entry point of the benchmark; it is started by sandmeter-lab bench only")
	}
	hs := os.NewFile(baselineHandshake, "handshake")
	var cfg childConfig
	if err := json.NewDecoder(hs).Decode(&cfg); err != nil {
		return fmt.Errorf("read the instructions: %w", err)
	}
	hs.Close()

	// The parent checked this from outside. Checked again from inside, it
	// costs one read and holds even if the parent is not the one expected.
	uidMap, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		return fmt.Errorf("read the uid map: %w", err)
	}
	if fields := strings.Fields(string(uidMap)); len(fields) != 3 || (fields[0] == "0" && fields[1] == "0") {
		return fmt.Errorf("the uid map is %q: refusing to run the image's shell as root of the host", strings.TrimSpace(string(uidMap)))
	}

	// Nothing mounted here may reach the namespace this one was copied from.
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make the mounts private: %w", err)
	}
	root := cfg.Root
	if root == "" {
		switch {
		case cfg.RootFD != 0:
			if err := unix.MoveMount(cfg.RootFD, "", unix.AT_FDCWD, cfg.Mount, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
				return fmt.Errorf("attach the root made from the image layers: %w", err)
			}
		default:
			// userxattr: an overlay mounted from a user namespace keeps its
			// own marks in the user.* attributes, the only ones it may write.
			opts := fmt.Sprintf("userxattr,lowerdir=%s,upperdir=%s,workdir=%s", strings.Join(cfg.Lowers, ":"), cfg.Upper, cfg.Work)
			if err := unix.Mount("overlay", cfg.Mount, "overlay", 0, opts); err != nil {
				return fmt.Errorf("mount the root from %d image layers: %w", len(cfg.Lowers), err)
			}
		}
		root = cfg.Mount
	}
	if err := unix.Chroot(root); err != nil {
		return fmt.Errorf("change root to %s: %w", root, err)
	}
	if err := unix.Chdir("/"); err != nil {
		return err
	}
	if err := os.MkdirAll("/workspace", 0o755); err != nil {
		return err
	}
	// The shell gets the three standard descriptors and no other.
	for n := baselineHandshake; n < baselineHandshake+cfg.Files+3; n++ {
		unix.CloseOnExec(n)
	}
	env := []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root"}
	return fmt.Errorf("execute the image's /bin/sh: %w", unix.Exec("/bin/sh", []string{"sh", "-c", cfg.Script}, env))
}
