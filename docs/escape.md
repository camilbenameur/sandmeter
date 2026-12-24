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
