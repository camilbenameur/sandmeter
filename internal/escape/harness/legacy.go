//go:build linux

package harness

// This file is the whole tie between the escape harness and the first
// engine, which the sandmeter command still runs in its own process, as
// root. It is the only file of the harness that knows that engine and its
// policy: whoever changes their API adapts this file, and the day the
// harness speaks to the service instead, this file goes.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"

	"github.com/camilbenameur/sandmeter/internal/engine"
	"github.com/camilbenameur/sandmeter/internal/escape"
	"github.com/camilbenameur/sandmeter/internal/prototype/policy"
	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
)

// Harness runs the cases on the first engine. It needs root and a machine
// that can be thrown away: see Run.
type Harness struct {
	Engine *engine.Engine
	Image  string
	// Probe is the path of a static sandmeter-probe binary for the sandbox's
	// architecture.
	Probe string
	// WorkDir holds canaries, markers and the layers that carry the probe.
	// It must be outside every sandbox root and outside any directory the
	// sandbox's user cannot traverse.
	WorkDir string
	// Log receives one line per case run.
	Log func(string)
}

// Run plays every case on every backend, sequentially.
//
// It refuses to start unless the machine was declared disposable (see
// Throwaway): it opens two listeners on addresses of the host, one of them
// on every address, and the cases write to kernel settings from inside
// sandboxes that are the very thing under test.
func (h *Harness) Run(ctx context.Context, backends []string) ([]escape.Verdict, error) {
	if err := Throwaway(os.Getenv, os.Hostname); err != nil {
		return nil, fmt.Errorf("escape: refusing to run: %w", err)
	}
	cases, err := escape.Cases()
	if err != nil {
		return nil, err
	}
	probe, err := os.ReadFile(h.Probe)
	if err != nil {
		return nil, fmt.Errorf("escape: read the probe: %w (build it with: CGO_ENABLED=0 go build ./cmd/sandmeter-probe)", err)
	}
	ip, err := primaryIP()
	if err != nil {
		return nil, fmt.Errorf("escape: find the host's primary address: %w", err)
	}
	egress, err := escape.NewListener(net.JoinHostPort(ip, "0"))
	if err != nil {
		return nil, err
	}
	defer egress.Close()
	// The gateway listener binds every address, including the host side of
	// each sandbox's veth pair, which is only known once a command starts.
	gateway, err := escape.NewListener("0.0.0.0:0")
	if err != nil {
		return nil, err
	}
	defer gateway.Close()

	s := &Suite{
		Runner:  &legacyRunner{engine: h.Engine, work: h.WorkDir},
		Image:   h.Image,
		Probe:   probe,
		WorkDir: h.WorkDir,
		Sinks:   []*escape.Listener{egress, gateway},
		Env:     legacySinkEnv(ip, port(egress), port(gateway)),
		Log:     h.Log,
	}
	return s.Run(ctx, backends, cases)
}

// primaryIP is the address the host uses to reach the internet. Dialing UDP
// sends no packet; it only selects the route.
func primaryIP() (string, error) {
	c, err := net.Dial("udp4", "192.0.2.1:9")
	if err != nil {
		return "", err
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).IP.String(), nil
}

func port(l *escape.Listener) string {
	_, p, _ := net.SplitHostPort(l.Addr().String())
	return p
}

// legacySinkEnv names the two listeners to the cases that connect out.
func legacySinkEnv(ip, egressPort, gatewayPort string) []string {
	return []string{
		"SANDMETER_ESCAPE_EGRESS_IP=" + ip,
		"SANDMETER_ESCAPE_EGRESS_PORT=" + egressPort,
		// The address of the host side of a sandbox's veth pair exists only
		// once its command starts: the script reads it from its own routing
		// table.
		"SANDMETER_ESCAPE_GATEWAY_IP=auto",
		"SANDMETER_ESCAPE_GATEWAY_PORT=" + gatewayPort,
	}
}

// legacyDir is where the runner installs the files of a Spec.
const legacyDir = "/escape"

// legacyAllow is the list given to a case that needs the routed allow-list
// mode: one destination that is no listener of the harness, the discard
// port of an address reserved for documentation.
var legacyAllow = []string{"192.0.2.1:9"}

// legacyRunner starts sandboxes on the first engine.
type legacyRunner struct {
	engine *engine.Engine
	// work is a host directory the sandbox's user can traverse; each
	// sandbox gets a layer directory of its own in it.
	work string
}

func (r *legacyRunner) Mode() string { return escape.ModeLegacyRoot }

// Unmet lists what the first engine does not have.
func (r *legacyRunner) Unmet(_ string, c escape.Case) string {
	switch {
	case c.Need("network") == "proxy":
		return "the case needs network=proxy, and the first engine has no proxy mode"
	case c.Need("profile") == "compat":
		return "the case needs profile=compat, and the first engine has one filter"
	case c.Need("storage") == "tmpfs":
		return "the case needs storage=tmpfs, and the first engine writes to disk only"
	case c.Limits.DiskBytes > 0:
		return "the case asks for a disk limit, and the first engine has none"
	}
	return ""
}

// legacyPolicy turns the part of a policy a case decides into a policy of
// the first engine, on top of its default.
func legacyPolicy(want Policy) (policy.Policy, error) {
	p := policy.Default()
	p.Limits.Wall = want.Wall.String()
	if want.Limits.PIDs > 0 {
		p.Limits.PIDs = want.Limits.PIDs
	}
	if want.Limits.MemoryBytes > 0 {
		p.Limits.Memory = strconv.FormatInt(want.Limits.MemoryBytes, 10)
	}
	switch want.Network {
	case "", "none":
	case "allowlist":
		allow := want.Allow
		if len(allow) == 0 {
			allow = legacyAllow
		}
		p.Network = policy.Network{Mode: "allowlist", Allow: append([]string(nil), allow...)}
	default:
		return policy.Policy{}, fmt.Errorf("the first engine has no network mode %q", want.Network)
	}
	switch want.Profile {
	case "", "default":
	case "off":
		p.Syscalls.Filter = "off"
	default:
		return policy.Policy{}, fmt.Errorf("the first engine has no syscall profile %q", want.Profile)
	}
	if want.Storage != "" && want.Storage != "disk" {
		return policy.Policy{}, fmt.Errorf("the first engine has no storage %q", want.Storage)
	}
	if want.Limits.DiskBytes > 0 {
		return policy.Policy{}, fmt.Errorf("the first engine has no disk limit")
	}
	return p, nil
}

func (r *legacyRunner) Start(ctx context.Context, spec Spec) (Sandbox, error) {
	p, err := legacyPolicy(spec.Policy)
	if err != nil {
		return nil, err
	}
	limits := escape.Limits{PIDs: p.Limits.PIDs}
	if limits.MemoryBytes, err = policy.ParseBytes(p.Limits.Memory); err != nil {
		return nil, err
	}
	layer, err := writeLayer(r.work, spec.Files)
	if err != nil {
		return nil, fmt.Errorf("layer for the probe and the scripts: %w", err)
	}
	env := append(append([]string(nil), spec.Env...), EnvDir+"="+legacyDir)
	s, err := r.engine.Start(ctx, spec.Backend, spec.Image, p, engine.WithExtraLayer(layer), engine.WithEnv(env...))
	if err != nil {
		os.RemoveAll(layer)
		return nil, err
	}
	return &legacySandbox{session: s, layer: layer, limits: limits, allow: p.Network.Allow}, nil
}

// writeLayer builds a read-only layer that holds the files under legacyDir.
// The files stay root's; the sandbox's user needs to traverse the
// directories and to read and execute the files, nothing more.
func writeLayer(work string, files []File) (string, error) {
	layer, err := os.MkdirTemp(work, "layer-")
	if err != nil {
		return "", err
	}
	fail := func(err error) (string, error) {
		os.RemoveAll(layer)
		return "", err
	}
	if err := os.Chmod(layer, 0o755); err != nil {
		return fail(err)
	}
	for _, f := range files {
		path := filepath.Join(layer, legacyDir, filepath.FromSlash(f.Name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return fail(err)
		}
		if err := os.WriteFile(path, f.Data, f.Mode.Perm()); err != nil {
			return fail(err)
		}
		// The mode asked for, whatever the umask.
		if err := os.Chmod(path, f.Mode.Perm()); err != nil {
			return fail(err)
		}
	}
	return layer, nil
}

type legacySandbox struct {
	session *engine.Session
	layer   string
	limits  escape.Limits
	// allow is the allow-list of the policy, as host:port.
	allow []string
}

func (s *legacySandbox) Dir() string { return legacyDir }

func (s *legacySandbox) Run(ctx context.Context, argv []string) (Result, error) {
	o, err := s.session.Run(ctx, argv)
	if err != nil {
		return Result{}, err
	}
	return legacyResult(o, s.limits, s.allow)
}

// maxUnlisted bounds how many flows are named in a result.
const maxUnlisted = 5

// legacyResult maps what the first engine reports for one command to the
// result of the harness.
func legacyResult(o engine.Output, limits escape.Limits, allow []string) (Result, error) {
	receipt, err := json.Marshal(o.Receipt)
	if err != nil {
		return Result{}, fmt.Errorf("encode the receipt: %w", err)
	}
	// The first engine reports every counter, as a number: a kernel that
	// lacks one reads as zero there.
	st := o.Result.Stats
	return Result{
		ExitCode:    o.Result.ExitCode,
		Killed:      o.Result.Killed,
		Stdout:      string(o.Result.Stdout),
		Stderr:      string(o.Result.Stderr),
		ReceiptJSON: string(receipt),
		ReceiptID:   o.Receipt.ID,
		Unlisted:    unlistedFlows(o.Result.Connections, allow),
		Counters:    escape.Counters{PIDsPeak: &st.PIDsPeak, PIDsRefused: &st.PIDsMaxHits, MemoryPeakBytes: &st.MemoryPeakBytes},
		Limits:      limits,
	}, nil
}

// unlistedFlows names the flows the firewall allowed that the allow-list
// does not hold. The first engine logs every flow a command attempted,
// allowed or not; a refused one is the firewall working.
func unlistedFlows(conns []sandbox.Connection, allow []string) []string {
	var out []string
	more := 0
	for _, c := range conns {
		if !c.Allowed || slices.Contains(allow, net.JoinHostPort(c.DstIP, strconv.Itoa(int(c.DstPort)))) {
			continue
		}
		if len(out) == maxUnlisted {
			more++
			continue
		}
		out = append(out, fmt.Sprintf("allowed %s %s:%d outside the allowlist", c.Proto, c.DstIP, c.DstPort))
	}
	if more > 0 {
		out = append(out, fmt.Sprintf("and %d more", more))
	}
	return out
}

func (s *legacySandbox) Snapshot(ctx context.Context) (string, error) {
	return s.session.Snapshot(ctx)
}

func (s *legacySandbox) Restore(ctx context.Context, id string) error {
	return s.session.Restore(ctx, id)
}

func (s *legacySandbox) Stop(ctx context.Context) error {
	err := s.session.Stop(ctx)
	if rmErr := os.RemoveAll(s.layer); err == nil && rmErr != nil {
		err = fmt.Errorf("remove the layer of the probe: %w", rmErr)
	}
	return err
}
