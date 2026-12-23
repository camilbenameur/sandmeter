package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/camilbenameur/sandmeter/internal/backend/gvisor"
	"github.com/camilbenameur/sandmeter/internal/backend/native"
	"github.com/camilbenameur/sandmeter/internal/engine"
	"github.com/camilbenameur/sandmeter/internal/image"
	"github.com/camilbenameur/sandmeter/internal/layout"
	protopolicy "github.com/camilbenameur/sandmeter/internal/prototype/policy"
	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
	"github.com/camilbenameur/sandmeter/policy"
	"github.com/camilbenameur/sandmeter/receipt"
)

// This file is the lab's only door to the code that starts sandboxes: the
// engine, the backends and the image store are imported here and nowhere
// else in the lab. The benchmark and the eval are written against small
// interfaces of their own, and what follows adapts the engine to them. When
// the way sandboxes are started changes, this file changes and they do not.
//
// The lab shares its SANDMETER_HOME with cmd/sandmeter: the id shift, the
// paths and the backends below must stay the same as in
// cmd/sandmeter/setup.go, or the two binaries would not agree on the image
// layers and the signing key they find there.

// idShift is the host uid/gid of root inside every sandbox. Image layers
// are extracted with this ownership.
const idShift = layout.DefaultIDBase

// idCount is the number of ids of a sandbox, from idShift up.
const idCount = 65536

func home() string {
	if h := os.Getenv("SANDMETER_HOME"); h != "" {
		return h
	}
	return "/var/lib/sandmeter"
}

func keyPath() string { return filepath.Join(home(), "receipt.key") }

// labHost starts sandboxes for the lab.
type labHost struct {
	e *engine.Engine
}

// newLabHost builds the engine with the signing key, creating the key on
// first use. Receipts go to receiptDir.
func newLabHost(receiptDir string) (*labHost, error) {
	if err := os.MkdirAll(home(), 0o700); err != nil {
		return nil, fmt.Errorf("create the state directory %s: %w; the lab starts sandboxes and needs root: run it as root, or set SANDMETER_HOME to a directory it may create", home(), err)
	}
	key, err := receipt.LoadOrCreateKey(keyPath())
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	return &labHost{e: &engine.Engine{
		Store: &image.Store{Root: filepath.Join(home(), "images"), IDShift: idShift},
		Backends: map[string]sandbox.Backend{
			"native": native.New(native.Options{IDShift: idShift}),
			"gvisor": gvisor.New(gvisor.Options{IDShift: idShift}),
		},
		Key:        key,
		ReceiptDir: receiptDir,
		Version:    version,
	}}, nil
}

// errUnknownBackend marks a backend name that the lab does not have.
var errUnknownBackend = errors.New("unknown backend")

// probe says whether a backend can start a sandbox on this host, without
// starting one, and returns the version of the runtime it wraps, if any.
func (h *labHost) probe(backend string) (version string, err error) {
	b, ok := h.e.Backends[backend]
	if !ok {
		return "", fmt.Errorf("%w %q (have %s)", errUnknownBackend, backend, strings.Join(h.e.BackendNames(), ", "))
	}
	if os.Geteuid() != 0 {
		return "", fmt.Errorf("backend %q needs root to start a sandbox", backend)
	}
	if backend == "gvisor" {
		if _, err := exec.LookPath("runsc"); err != nil {
			return "", fmt.Errorf("backend %q: runsc is not installed: %w", backend, err)
		}
	}
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		return "", fmt.Errorf("backend %q: cgroup v2 is not mounted at /sys/fs/cgroup: %w", backend, err)
	}
	if v, ok := b.(engine.Versioner); ok {
		version = v.Version()
	}
	return version, nil
}

// labInfo describes a started sandbox.
type labInfo struct {
	Backend, BackendVersion string
	ImageRef, ImageDigest   string
	// Layers are the directories of the image's layers, bottom layer first.
	Layers []string
}

// labResult is the outcome of one command.
type labResult struct {
	ExitCode       int
	Killed         string
	Stdout, Stderr []byte
	Truncated      bool
	// Duration is the run time of the command as the backend reports it.
	Duration time.Duration
	// Receipt is the path of the signed record, and PolicySHA256 the policy
	// hash it carries.
	Receipt, PolicySHA256 string
}

// labSession is one started sandbox.
type labSession struct {
	s    *engine.Session
	info labInfo
	// files is the directory that holds the extra files of the session; it
	// is removed when the session stops.
	files string
}

// start starts a sandbox on backend from imageRef. files are placed in the
// sandbox, read-only, as a layer above the image.
func (h *labHost) start(ctx context.Context, backend, imageRef string, p policy.Policy, files map[string][]byte, env []string) (*labSession, error) {
	pp, penv, err := prototypePolicy(p)
	if err != nil {
		return nil, err
	}
	opts := []engine.StartOption{engine.WithEnv(append(penv, env...)...)}
	dir := ""
	if len(files) > 0 {
		if dir, err = filesLayer(home(), files); err != nil {
			return nil, err
		}
		opts = append(opts, engine.WithExtraLayer(dir))
	}
	s, err := h.e.Start(ctx, backend, imageRef, pp, opts...)
	if err != nil {
		if dir != "" {
			err = errors.Join(err, os.RemoveAll(dir))
		}
		return nil, err
	}
	version, _ := h.probe(backend)
	return &labSession{s: s, files: dir, info: labInfo{
		Backend: backend, BackendVersion: version,
		ImageRef: s.Image.Ref, ImageDigest: s.Image.Digest,
		Layers: append([]string(nil), s.Image.Layers...),
	}}, nil
}

func (s *labSession) run(ctx context.Context, argv []string) (labResult, error) {
	o, err := s.s.Run(ctx, argv)
	return labResult{
		ExitCode: o.Result.ExitCode, Killed: o.Result.Killed,
		Stdout: o.Result.Stdout, Stderr: o.Result.Stderr,
		Truncated: o.Result.StdoutTruncated || o.Result.StderrTruncated,
		Duration:  o.Result.Duration,
		Receipt:   o.ReceiptPath, PolicySHA256: o.Receipt.PolicySHA256,
	}, err
}

func (s *labSession) snapshot(ctx context.Context) (string, error) { return s.s.Snapshot(ctx) }

func (s *labSession) restore(ctx context.Context, id string) error { return s.s.Restore(ctx, id) }

func (s *labSession) stop(ctx context.Context) error {
	err := s.s.Stop(ctx)
	if s.files != "" {
		err = errors.Join(err, os.RemoveAll(s.files))
	}
	return err
}

// filesLayer writes files into a new directory under parent, laid out as
// the layer of a root filesystem: directories 0755, files 0644, readable by
// every user of the sandbox.
func filesLayer(parent string, files map[string][]byte) (string, error) {
	dir, err := os.MkdirTemp(parent, "lab-files-")
	if err != nil {
		return "", err
	}
	fail := func(err error) (string, error) { return "", errors.Join(err, os.RemoveAll(dir)) }
	if err := os.Chmod(dir, 0o755); err != nil {
		return fail(err)
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		// A name is an absolute path of the sandbox, in its simplest form:
		// nothing in it may lead out of the layer.
		if !filepath.IsAbs(name) || filepath.Clean(name) != name || name == "/" {
			return fail(fmt.Errorf("extra file %q: want a clean absolute path", name))
		}
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return fail(err)
		}
		if err := os.WriteFile(path, files[name], 0o644); err != nil {
			return fail(err)
		}
	}
	return dir, nil
}

// prototypePolicy expresses a policy in the form the first engine takes,
// and returns the environment the policy sets. The first engine knows less
// than the policy schema: anything it cannot express is refused here, by
// name, so that the lab never runs a sandbox weaker or different from the
// one it records.
func prototypePolicy(p policy.Policy) (protopolicy.Policy, []string, error) {
	out := protopolicy.Default()
	refuse := func(key, why string) (protopolicy.Policy, []string, error) {
		return protopolicy.Policy{}, nil, fmt.Errorf("policy key %s: %s, which the engine the lab runs on cannot express", key, why)
	}
	if v, ok := p.Limits.CPU.Value(); ok {
		out.Limits.CPU = v
	} else if p.Limits.CPU.IsUnlimited() {
		out.Limits.CPU = 0
	}
	if v, ok := p.Limits.PIDs.Value(); ok {
		if v != float64(int64(v)) {
			return refuse("limits.pids", "is not a whole number")
		}
		out.Limits.PIDs = int64(v)
	} else if p.Limits.PIDs.IsUnlimited() {
		out.Limits.PIDs = 0
	}
	switch p.Limits.Memory {
	case "":
	case policy.Unlimited:
		out.Limits.Memory = ""
	default:
		out.Limits.Memory = p.Limits.Memory
	}
	switch p.Limits.Wall {
	case "":
	case policy.Unlimited:
		out.Limits.Wall = ""
	default:
		out.Limits.Wall = p.Limits.Wall
	}
	if p.Limits.Disk != "" {
		return refuse("limits.disk", "asks for a disk quota")
	}
	if p.Storage.Upper != "" && p.Storage.Upper != policy.UpperDisk {
		return refuse("storage.upper", "asks for "+p.Storage.Upper)
	}
	if p.Network.Mode != "" && p.Network.Mode != policy.NetworkNone {
		return refuse("network.mode", "asks for "+p.Network.Mode)
	}
	if len(p.Network.Allow) > 0 {
		return refuse("network.allow", "lists destinations")
	}
	if p.Filesystem.ReadOnlyRoot != nil {
		out.Filesystem.ReadOnlyRoot = *p.Filesystem.ReadOnlyRoot
	}
	switch p.Syscalls.Profile {
	case "", policy.ProfileDefault:
		out.Syscalls.Filter = "default"
	case policy.ProfileOff:
		out.Syscalls.Filter = "off"
	default:
		return refuse("syscalls.profile", "asks for "+p.Syscalls.Profile)
	}
	if len(p.Process.EnvPass) > 0 {
		return refuse("process.env_pass", "passes variables of the caller")
	}
	if p.Process.Workdir != "" {
		return refuse("process.workdir", "sets a working directory")
	}
	if len(p.Workspace.Exclude) > 0 {
		return refuse("workspace.exclude", "describes a project import")
	}
	var env []string
	for name, value := range p.Process.Env {
		env = append(env, name+"="+value)
	}
	sort.Strings(env)
	return out, env, nil
}
