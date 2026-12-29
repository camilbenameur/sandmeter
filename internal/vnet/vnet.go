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
	"path/filepath"
	"strconv"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"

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
		host:  fmt.Sprintf("rf%dh", idx),
		Table: fmt.Sprintf("sandmeter_%d", idx),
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

// Close removes the ruleset, the veth pair and the claim, in that order.
// Deleting the host end deletes both ends.
func (vp *Pair) Close() {
	// Also after a failed load: a cancel can kill nft once the kernel has
	// taken the table. A table that does not exist is not an error.
	_ = netpolicy.Delete(context.Background(), vp.Table)
	if vp.created {
		if l, err := netlink.LinkByName(vp.host); err == nil {
			_ = netlink.LinkDel(l)
		}
	}
	_ = vp.claim.Release()
}
