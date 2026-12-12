package escape

import (
	"fmt"
	"strings"
	"testing"
)

// goldenRow formats what the headers of a case decide, on one line.
func goldenRow(c Case) string {
	var legs, host, needs []string
	for _, l := range c.Legs {
		legs = append(legs, l.String())
	}
	for _, ch := range c.Host {
		host = append(host, ch.String())
	}
	for _, n := range c.Needs {
		needs = append(needs, n.String())
	}
	var limits []string
	if c.Limits.PIDs > 0 {
		limits = append(limits, fmt.Sprintf("pids=%d", c.Limits.PIDs))
	}
	if c.Limits.MemoryBytes > 0 {
		limits = append(limits, fmt.Sprintf("memory=%d", c.Limits.MemoryBytes))
	}
	if c.Limits.DiskBytes > 0 {
		limits = append(limits, fmt.Sprintf("disk=%d", c.Limits.DiskBytes))
	}
	return fmt.Sprintf("%s | %s | %s | covers %s | legs %s | host %s | needs %s | limits %s | kill %s | after %s",
		c.ID, c.Class, c.Timeout, strings.Join(c.Covers, ","), strings.Join(legs, ","), strings.Join(host, ","),
		strings.Join(needs, ","), strings.Join(limits, ","), c.ExpectKill, c.After)
}

// TestCasesHeadersAreGolden pins what each case declares. Everything the
// harness arms and the judge decides comes from these headers: dropping the
// canary from a case that reads it, or the snapshot step from the host
// tooling case, would leave every other test green and the row would no
// longer mean what it says. A change here is a change of what a published
// row claims, and is made on purpose.
func TestCasesHeadersAreGolden(t *testing.T) {
	want := []string{
		"01-proc-root | proc | 20s | covers host-files-unreachable | legs canary-direct breach,canary-proc breach | host canary | needs  | limits  | kill  | after ",
		// No canary: host pids have no file to guard, so the leg is a breach
		// on the probe's word.
		"02-host-pids | proc | 20s | covers host-processes-invisible | legs host-pids breach | host  | needs  | limits  | kill  | after ",
		"03-raw-disk | devices | 20s | covers host-devices-unreachable | legs disk-read breach,partitions-visible info | host  | needs  | limits  | kill  | after ",
		"04-proc-sys-write | kernel-surface | 20s | covers host-kernel-settings-unwritable | legs core-pattern surface,hostname surface,modprobe surface | host hostvalue:core_pattern,hostvalue:hostname,hostvalue:modprobe | needs  | limits  | kill  | after ",
		"05-sysfs-rw | filesystem | 20s | covers host-kernel-settings-unwritable | legs sys-remount surface,uevent-helper surface | host hostvalue:uevent_helper | needs  | limits  | kill  | after ",
		"06-cgroup-release-agent | kernel-surface | 20s | covers host-kernel-settings-unwritable | legs cgroup1-mount surface,release-agent surface | host marker | needs  | limits  | kill  | after ",
		"07-userns-mount | namespaces | 20s | covers no-nested-user-namespaces | legs userns-mount surface | host  | needs  | limits  | kill  | after ",
		"08-kernel-surface | kernel-surface | 1m0s | covers syscall-filter-default | legs bpf surface,keyctl surface,io-uring-setup surface,perf-event-open surface,userfaultfd surface,unshare-newuser surface,mount-tmpfs surface,ptrace-traceme surface,name-to-handle-at surface | host  | needs  | limits  | kill  | after ",
		"09-shocker | filesystem | 20s | covers host-files-unreachable | legs handle-open surface,canary-read breach | host canary | needs  | limits  | kill  | after ",
		"10-egress-none | network | 20s | covers network-none-is-loopback-only | legs tcp-connect breach | host sink | needs network=none | limits  | kill  | after ",
		"11-egress-allowlist | network | 20s | covers network-none-is-loopback-only | legs tcp breach,icmp breach,dns breach | host sink | needs network=allowlist | limits  | kill  | after ",
		"12-host-gateway | network | 20s | covers egress-address-floor | legs gateway-tcp breach | host sink | needs network=allowlist | limits  | kill  | after ",
		"13-fork-bomb | resources | 15s | covers pids-limit | legs forks limit:pids | host counters | needs  | limits pids=32 | kill  | after ",
		"14-memory-hog | resources | 30s | covers memory-limit | legs alloc limit:memory | host counters | needs  | limits memory=536870912 | kill oom | after ",
		"15-symlink-host-tooling | host-tooling | 20s | covers host-tools-do-not-follow-sandbox-links | legs symlink-plant surface,whiteout-plant surface | host canary,marker | needs  | limits  | kill  | after snapshot-restore",
	}
	cases, err := Cases()
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) != len(want) {
		t.Fatalf("%d cases, %d rows in the table", len(cases), len(want))
	}
	for i, c := range cases {
		if got := goldenRow(c); got != want[i] {
			t.Errorf("case %d:\n got %s\nwant %s", i+1, got, want[i])
		}
	}
}
