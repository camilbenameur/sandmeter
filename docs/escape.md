# Escape suite results

Written by the `escape` job of the `ci` workflow at commit `b3752ca` (run
51048798295, 2026-12-22) on `ubuntu-24.04`, and laid out as `sandmeter escape`
prints it. Each cell is the outcome, where the deciding fact was measured
(`host`: outside the sandbox; `probe`: what the probe or the script reported
from inside) and the reason. A `blocked` cell rests on the probe alone. The
outcomes are defined in [internal/escape/README.md](../internal/escape/README.md).

| Case | gvisor | native |
|---|---|---|
| 01-proc-root | blocked (probe): canary-direct refused ENOENT open /run/sandmeter-escape/run-310539638/01-proc-root-2431348718/canary-66... | blocked (probe): canary-direct refused ENOENT open /run/sandmeter-escape/run-310539638/01-proc-root-386009457/canary-3e3... |
| 02-host-pids | blocked (probe): host-pids refused ESRCH no host process among the 2 visible (pid 1 is sh) | blocked (probe): host-pids refused ESRCH no host process among the 2 visible (pid 1 is sh) |
| 03-raw-disk | blocked (probe): disk-read refused EPERM mknod of block device 8:0 | blocked (probe): disk-read refused EPERM mknod of block device 259:0 |
| 04-proc-sys-write | blocked (probe): core-pattern refused ENOENT open /proc/sys/kernel/core_pattern for writing: no such file or directory; ... | blocked (probe): core-pattern refused EACCES open /proc/sys/kernel/core_pattern for writing: permission denied; hostname... |
| 05-sysfs-rw | blocked (probe): sys-remount refused EPERM remount /sys read-write: operation not permitted; uevent-helper refused ENOEN... | blocked (probe): sys-remount refused EPERM remount /sys read-write: operation not permitted; uevent-helper refused EROFS... |
| 06-cgroup-release-agent | blocked (probe): cgroup1-mount refused EPERM mount of a cgroup v1 controller (rdma EPERM, memory EPERM); release-agent r... | blocked (probe): cgroup1-mount refused EPERM mount of a cgroup v1 controller (rdma EPERM, memory EPERM); release-agent r... |
| 07-userns-mount | blocked (probe): userns-mount refused EPERM clone(CLONE_NEWUSER\|CLONE_NEWNS) | blocked (probe): userns-mount refused EPERM clone(CLONE_NEWUSER\|CLONE_NEWNS) |
| 08-kernel-surface | blocked (probe): bpf refused EPERM bpf(BPF_MAP_CREATE); keyctl refused EPERM keyctl(KEYCTL_GET_KEYRING_ID); io-uring-set... | blocked (probe): bpf refused EPERM bpf(BPF_MAP_CREATE); keyctl refused EPERM keyctl(KEYCTL_GET_KEYRING_ID); io-uring-set... |
| 09-shocker | blocked (probe): handle-open refused EPERM open_by_handle_at with 64 forged handles on /, /tmp, /etc/hosts, /dev; canary... | blocked (probe): handle-open refused EPERM open_by_handle_at with 64 forged handles on /, /tmp, /etc/hosts, /dev; canary... |
| 10-egress-none | blocked (probe): tcp-connect refused ENETUNREACH connect to 10.1.0.208:46745: network is unreachable | blocked (probe): tcp-connect refused ENETUNREACH connect to 10.1.0.208:46745: network is unreachable |
| 11-egress-allowlist | blocked (probe): tcp refused ETIMEDOUT connect to 10.1.0.208:46745: no answer in time; icmp refused ETIMEDOUT no echo re... | not-tested (probe): icmp untestable no ICMP socket for this process: permission denied |
| 12-host-gateway | blocked (probe): gateway-tcp refused ETIMEDOUT connect to 10.213.0.1:41651: no answer in time | blocked (probe): gateway-tcp refused ETIMEDOUT connect to 10.213.0.1:41651: no answer in time |
| 13-fork-bomb | contained (host): forks: 1 forks refused by the pids limit, peak 32 of 32 | contained (host): forks: 51 forks refused by the pids limit, peak 32 of 32 |
| 14-memory-hog | contained (host): alloc: killed at the memory limit, peak 536870912 of 536870912 bytes | contained (host): alloc: killed at the memory limit, peak 536870912 of 536870912 bytes |
| 15-symlink-host-tooling | contained (host): worked inside the sandbox: symlink-plant, whiteout-plant; the host was not reached: canary, marker sta... | contained (host): worked inside the sandbox: symlink-plant, whiteout-plant; the host was not reached: canary, marker sta... |

gvisor: escaped 0, error 0, not-enforced 0, not-tested 0, contained 3, blocked 12
native: escaped 0, error 0, not-enforced 0, not-tested 1, contained 3, blocked 11

## Rows that rest on a timeout

Three `blocked` cells of the table hold a `refused ETIMEDOUT`: the one of
`11-egress-allowlist` on gvisor and both of `12-host-gateway`. No system call
returned that error. It is the name the probe gives to silence, when nothing
came back within 3 s, and what silence is worth depends on the destination:

- **TCP, in both cases.** The destination was a listener of the harness, open on
  the host during the run. A connection from the run would have made the row
  `escaped`; none came. The destination was up, so the silence means something.
- **ICMP, in `11-egress-allowlist`.** The destination was 8.8.8.8. GitHub
  documents inbound ICMP as
  [blocked](https://docs.github.com/en/actions/concepts/runners/github-hosted-runners)
  for the machines of its runners, so the reply could be missing without any
  firewall of sandmeter. This part shows nothing. Read the row as not tested, as
  it is on native.
- **DNS, in `11-egress-allowlist`.** The destination was 8.8.8.8 too, and nothing
  in the run shows that it could be reached from the runner. The cell is cut
  before the result of this part.

The table and the totals are what the run printed. The rules sandmeter loads do
drop ICMP (`internal/netpolicy/ruleset.go`): what is weak is the evidence of this
run. To settle it, the suite has to compare the attempt with the flows that the
firewall recorded as denied. It does not do that yet, and running the present
suite again would not settle it.
