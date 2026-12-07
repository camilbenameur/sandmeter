//go:build linux

package gvisor

import (
	"encoding/json"
	"fmt"

	"github.com/camilbenameur/sandmeter/internal/caps"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// ociVersion is the version of the runtime specification the configuration
// is written for.
const ociVersion = "1.0.2"

// defaultHostname is the host name inside the sandbox when the Spec names none.
const defaultHostname = "sandbox"

// The OCI runtime configuration, with the field names of the runtime
// specification. Structs and not maps, so that the bytes are the same for the
// same input and a golden file can say what is in force.
type (
	bundleConfig struct {
		Version  string     `json:"ociVersion"`
		Process  ociProcess `json:"process"`
		Root     ociRoot    `json:"root"`
		Hostname string     `json:"hostname"`
		Mounts   []ociMount `json:"mounts"`
		Linux    ociLinux   `json:"linux"`
	}
	ociProcess struct {
		Terminal        bool            `json:"terminal"`
		User            ociUser         `json:"user"`
		Args            []string        `json:"args"`
		Env             []string        `json:"env"`
		Cwd             string          `json:"cwd"`
		Capabilities    ociCapabilities `json:"capabilities"`
		Rlimits         []ociRlimit     `json:"rlimits"`
		NoNewPrivileges bool            `json:"noNewPrivileges"`
	}
	ociUser struct {
		UID uint32 `json:"uid"`
		GID uint32 `json:"gid"`
	}
	ociCapabilities struct {
		Bounding    []string `json:"bounding"`
		Effective   []string `json:"effective"`
		Permitted   []string `json:"permitted"`
		Inheritable []string `json:"inheritable"`
	}
	ociRlimit struct {
		Type string `json:"type"`
		Hard uint64 `json:"hard"`
		Soft uint64 `json:"soft"`
	}
	ociRoot struct {
		Path     string `json:"path"`
		Readonly bool   `json:"readonly"`
	}
	ociMount struct {
		Destination string   `json:"destination"`
		Type        string   `json:"type"`
		Source      string   `json:"source"`
		Options     []string `json:"options,omitempty"`
	}
	ociLinux struct {
		Namespaces  []ociNamespace  `json:"namespaces"`
		UIDMappings []ociIDMapping  `json:"uidMappings,omitempty"`
		GIDMappings []ociIDMapping  `json:"gidMappings,omitempty"`
		Seccomp     json.RawMessage `json:"seccomp,omitempty"`
	}
	ociNamespace struct {
		Type string `json:"type"`
	}
	ociIDMapping struct {
		ContainerID uint32 `json:"containerID"`
		HostID      uint32 `json:"hostID"`
		Size        uint32 `json:"size"`
	}
)

// ociInput is everything the configuration of one command depends on.
type ociInput struct {
	// Args, Env and Cwd are the command, its environment and its working
	// directory, all inside the sandbox.
	Args []string
	Env  []string
	Cwd  string
	// Hostname is the host name inside; empty means defaultHostname.
	Hostname string
	// RootPath is where the overlay is mounted on the host.
	RootPath string
	// ReadOnlyRoot makes the root read-only except /tmp and /workspace.
	ReadOnlyRoot bool
	// Seccomp is the linux.seccomp object, or empty for the profile "off".
	Seccomp json.RawMessage
	// Mapped says that the sandbox has a user namespace of its own that maps
	// ids 0 to sandbox.IDCount-1 to IDBase and up.
	Mapped bool
	IDBase uint32
}

// buildConfig returns the config.json of one command.
//
// There is no cgroupsPath and no resources section: runsc is started inside
// the cgroup leaf of the command (with --ignore-cgroups) and the limits are
// those of the session's group, which is the host's account of them. The
// network namespace is a new, empty one, and runsc is told --network=none as
// well.
func buildConfig(in ociInput) ([]byte, error) {
	if in.RootPath == "" || len(in.Args) == 0 || in.Cwd == "" {
		return nil, fmt.Errorf("%w: a configuration needs a root, a command and a working directory", sandbox.ErrInvalid)
	}
	if in.Mapped && in.IDBase == 0 {
		return nil, fmt.Errorf("%w: a user namespace that maps root to the id 0 of the host", sandbox.ErrInvalid)
	}
	hostname := in.Hostname
	if hostname == "" {
		hostname = defaultHostname
	}
	kept := caps.OCINames()
	env := in.Env
	if env == nil {
		env = []string{}
	}
	cfg := bundleConfig{
		Version: ociVersion,
		Process: ociProcess{
			User: ociUser{},
			Args: in.Args,
			Env:  env,
			Cwd:  in.Cwd,
			Capabilities: ociCapabilities{
				Bounding: kept, Effective: kept, Permitted: kept,
				// The inheritable set is empty and never null.
				Inheritable: []string{},
			},
			Rlimits: []ociRlimit{
				{Type: "RLIMIT_NOFILE", Hard: 4096, Soft: 4096},
				{Type: "RLIMIT_CORE", Hard: 0, Soft: 0},
			},
			NoNewPrivileges: true,
		},
		Root:     ociRoot{Path: in.RootPath, Readonly: in.ReadOnlyRoot},
		Hostname: hostname,
		Mounts: []ociMount{
			{Destination: "/proc", Type: "proc", Source: "proc"},
			{Destination: "/dev", Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "strictatime", "mode=755", "size=65536k"}},
			{Destination: "/sys", Type: "sysfs", Source: "sysfs", Options: []string{"nosuid", "noexec", "nodev", "ro"}},
		},
		Linux: ociLinux{
			Namespaces: []ociNamespace{{"pid"}, {"ipc"}, {"uts"}, {"mount"}, {"network"}},
			Seccomp:    in.Seccomp,
		},
	}
	if in.ReadOnlyRoot {
		for _, d := range []string{"/tmp", sandbox.WorkspaceDir} {
			cfg.Mounts = append(cfg.Mounts, ociMount{
				Destination: d, Type: "bind", Source: in.RootPath + d,
				Options: []string{"rbind", "rw", "nodev"},
			})
		}
	}
	if in.Mapped {
		m := []ociIDMapping{{ContainerID: 0, HostID: in.IDBase, Size: sandbox.IDCount}}
		cfg.Linux.Namespaces = append(cfg.Linux.Namespaces, ociNamespace{"user"})
		cfg.Linux.UIDMappings, cfg.Linux.GIDMappings = m, m
	}
	return json.MarshalIndent(cfg, "", "  ")
}
