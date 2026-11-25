package bench

import (
	"bufio"
	"fmt"
	"os"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"
)

// environment describes this machine for a record. stateDir is a directory
// of the filesystem that holds the writable layers.
func environment(stateDir string, build Build) Environment {
	return Environment{
		CPUModel:        cpuModel("/proc/cpuinfo"),
		VCPUs:           runtime.NumCPU(),
		MemoryMB:        memTotalMB("/proc/meminfo"),
		Kernel:          kernelRelease(),
		Arch:            runtime.GOARCH,
		GoVersion:       runtime.Version(),
		LabVersion:      orUnknown(build.Version),
		LabCommit:       orUnknown(build.Commit),
		StateFilesystem: filesystemType(stateDir),
	}
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// cpuModel reads the processor model from a cpuinfo file. x86 kernels give
// a "model name"; arm64 kernels give only the numeric identity of the core,
// which is returned as such.
func cpuModel(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return "unknown"
	}
	defer f.Close()
	fields := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		key, value, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if _, seen := fields[key]; !seen {
			fields[key] = value
		}
	}
	for _, key := range []string{"model name", "Model", "cpu model", "cpu"} {
		if v := fields[key]; v != "" {
			return v
		}
	}
	if impl, part := fields["CPU implementer"], fields["CPU part"]; impl != "" && part != "" {
		return fmt.Sprintf("implementer %s part %s", impl, part)
	}
	return "unknown"
}

func memTotalMB(path string) int64 {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, "MemTotal:"); ok {
			var kb int64
			if _, err := fmt.Sscanf(strings.TrimSpace(rest), "%d", &kb); err == nil {
				return kb / 1024
			}
		}
	}
	return 0
}

func kernelRelease() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return "unknown"
	}
	return unix.ByteSliceToString(u.Release[:])
}

// filesystems names the filesystem types a state directory is likely to be
// on, by the magic number statfs reports.
var filesystems = map[int64]string{
	unix.EXT4_SUPER_MAGIC:      "ext4",
	unix.XFS_SUPER_MAGIC:       "xfs",
	unix.BTRFS_SUPER_MAGIC:     "btrfs",
	unix.TMPFS_MAGIC:           "tmpfs",
	unix.OVERLAYFS_SUPER_MAGIC: "overlay",
	unix.F2FS_SUPER_MAGIC:      "f2fs",
	unix.NFS_SUPER_MAGIC:       "nfs",
	0x2fc12fc1:                 "zfs",
}

// filesystemType returns the type of the filesystem that holds dir, or the
// nearest existing directory above it.
func filesystemType(dir string) string {
	if dir == "" {
		return "unknown"
	}
	var st unix.Statfs_t
	for {
		err := unix.Statfs(dir, &st)
		if err == nil {
			break
		}
		parent := parentDir(dir)
		if parent == dir {
			return "unknown"
		}
		dir = parent
	}
	if name, ok := filesystems[int64(st.Type)]; ok {
		return name
	}
	return fmt.Sprintf("magic %#x", uint64(st.Type))
}

func parentDir(dir string) string {
	dir = strings.TrimRight(dir, "/")
	if i := strings.LastIndexByte(dir, '/'); i > 0 {
		return dir[:i]
	}
	return "/"
}
