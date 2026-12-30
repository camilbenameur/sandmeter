//go:build linux

// Package vnet gives a sandbox network namespace one veth link to the host,
// addresses from netpolicy.Allocate, a default route, and the nftables
// egress ruleset. Both backends use it.
package vnet

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/claim"
	"github.com/camilbenameur/sandmeter/internal/netpolicy"
)

// maxNetIndex matches the /30 pool of netpolicy.Allocate.
const maxNetIndex = 16384

// Pair is the network of one Exec: a veth pair, an address pair, an
// nftables table, and the claim that reserves the address index.
type Pair struct {
	index int
	claim *claim.Claim
	host  string
	// Table is the nftables table holding the ruleset and connection log.
	Table   string
	created bool
}

// claimDir is the directory under the state directory that holds one claim per
// index in use, named after it.
const claimDir = "net"

// reserveIndex claims the first index that nobody has a claim on, so two
// sandmeter processes on the same host never share an address pair. A claim
// that a killed process left is not taken again: its table and its link may
// still be there.
func reserveIndex(stateDir string) (int, *claim.Claim, error) {
	dir := filepath.Join(stateDir, claimDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, nil, err
	}
	for i := 0; i < maxNetIndex; i++ {
		c, err := claim.Take(filepath.Join(dir, strconv.Itoa(i)))
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return 0, nil, err
		}
		return i, c, nil
	}
	return 0, nil, errors.New("no free network index")
}

func hostName(index int) string { return fmt.Sprintf("rf%dh", index) }

func tableName(index int) string { return fmt.Sprintf("sandmeter_%d", index) }

// Setup creates the veth pair, moves one end into the network namespace ns
// as eth0, configures addresses and the default route, and applies the
// egress ruleset. On error everything created so far is removed. stateDir
// holds the claims that reserve address indexes.
func Setup(ctx context.Context, stateDir string, ns netns.NsHandle, dests []netpolicy.Dest) (vp *Pair, err error) {
	idx, reserved, err := reserveIndex(stateDir)
	if err != nil {
		return nil, err
	}
	vp = &Pair{
		index: idx,
		claim: reserved,
		host:  hostName(idx),
		Table: tableName(idx),
	}
	defer func() {
		if err != nil {
			vp.Close()
			vp = nil
		}
	}()
	addr, err := netpolicy.Allocate(idx)
	if err != nil {
		return vp, err
	}
	peer := fmt.Sprintf("rf%ds", idx)
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: vp.host, MTU: 1500}, PeerName: peer}
	// A stale pair from a crashed run would make LinkAdd fail; remove it.
	if old, err := netlink.LinkByName(vp.host); err == nil {
		_ = netlink.LinkDel(old)
	}
	if err := netlink.LinkAdd(veth); err != nil {
		return vp, fmt.Errorf("add veth: %w", err)
	}
	vp.created = true
	hostLink, err := netlink.LinkByName(vp.host)
	if err != nil {
		return vp, err
	}
	peerLink, err := netlink.LinkByName(peer)
	if err != nil {
		return vp, err
	}
	if err := netlink.AddrAdd(hostLink, &netlink.Addr{IPNet: prefixToIPNet(addr.Host)}); err != nil {
		return vp, fmt.Errorf("host address: %w", err)
	}
	if err := netlink.LinkSetUp(hostLink); err != nil {
		return vp, err
	}
	if err := netlink.LinkSetNsFd(peerLink, int(ns)); err != nil {
		return vp, fmt.Errorf("move veth into sandbox: %w", err)
	}
	h, err := netlink.NewHandleAt(ns)
	if err != nil {
		return vp, fmt.Errorf("netlink in sandbox netns: %w", err)
	}
	defer h.Close()
	inner, err := h.LinkByName(peer)
	if err != nil {
		return vp, err
	}
	if err := h.LinkSetName(inner, "eth0"); err != nil {
		return vp, err
	}
	if err := h.AddrAdd(inner, &netlink.Addr{IPNet: prefixToIPNet(addr.Sandbox)}); err != nil {
		return vp, fmt.Errorf("sandbox address: %w", err)
	}
	if err := h.LinkSetUp(inner); err != nil {
		return vp, err
	}
	gw := net.IP(addr.Host.Addr().AsSlice())
	if err := h.RouteAdd(&netlink.Route{LinkIndex: inner.Attrs().Index, Gw: gw}); err != nil {
		return vp, fmt.Errorf("default route: %w", err)
	}

	script, err := netpolicy.Ruleset(netpolicy.Plan{Table: vp.Table, HostIface: vp.host, Addr: addr, Allow: dests})
	if err != nil {
		return vp, err
	}
	if err := netpolicy.Apply(ctx, script); err != nil {
		return vp, err
	}
	return vp, nil
}

func prefixToIPNet(p netip.Prefix) *net.IPNet {
	ip := net.IP(p.Addr().AsSlice())
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(p.Bits(), len(ip)*8)}
}

// Close removes the veth pair and the ruleset, then gives up the claim.
// Deleting the host end deletes both ends. When one of the two cannot be
// removed the claim stays, held by nobody, for Reclaim to finish; a link that
// could not be removed keeps its ruleset.
func (vp *Pair) Close() {
	var err error
	if vp.created {
		err = removeLink(vp.host)
	}
	if err == nil {
		// Also after a failed load: a cancel can kill nft once the kernel
		// has taken the table. A table that does not exist is not an error,
		// and without nft this process loaded none.
		err = netpolicy.Delete(context.Background(), vp.Table)
		if errors.Is(err, exec.ErrNotFound) {
			err = nil
		}
	}
	if err != nil {
		_ = vp.claim.Close()
		return
	}
	_ = vp.claim.Release()
}

// Reclaim removes the networks whose owner was killed. It returns their
// indexes, and the files that reserve an index without saying whether it is
// in use, as earlier builds from source made them.
func Reclaim(ctx context.Context, stateDir string) (removed []int, unknown []string, err error) {
	return reclaim(stateDir, func(index int) error { return removeNetwork(ctx, index) })
}

func reclaim(stateDir string, remove func(index int) error) (removed []int, unknown []string, err error) {
	dir := filepath.Join(stateDir, claimDir)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	index := map[string]int{}
	var paths []string
	for _, e := range entries {
		// Only a name that reserveIndex gives.
		i, err := strconv.Atoi(e.Name())
		if err != nil || strconv.Itoa(i) != e.Name() || i < 0 || i >= maxNetIndex {
			continue
		}
		path := filepath.Join(dir, e.Name())
		index[path] = i
		paths = append(paths, path)
	}
	collected, unknown, err := claim.Collect(paths, func(path string) error {
		if err := remove(index[path]); err != nil {
			return fmt.Errorf("network %d: %w", index[path], err)
		}
		return nil
	})
	for _, path := range collected {
		removed = append(removed, index[path])
	}
	return removed, unknown, err
}

// removeNetwork removes the link first: whatever could still run in the
// sandbox is cut off before the rules that hold it back are gone.
func removeNetwork(ctx context.Context, index int) error {
	if err := removeLink(hostName(index)); err != nil {
		return err
	}
	return netpolicy.Delete(ctx, tableName(index))
}

// removeLink removes the link name. A link that is already gone is not an
// error.
func removeLink(name string) error {
	link, err := netlink.LinkByName(name)
	if err == nil {
		err = netlink.LinkDel(link)
	}
	// The kernel removes the link by itself with the namespace at its other end.
	if err != nil && !errors.As(err, new(netlink.LinkNotFoundError)) && !errors.Is(err, unix.ENODEV) {
		return fmt.Errorf("remove the link %s: %w", name, err)
	}
	return nil
}
