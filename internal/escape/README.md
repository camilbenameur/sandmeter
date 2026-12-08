# escape

A replayable escape test suite: a fixed set of shell scripts, each trying one
technique a sandboxed process might use to reach the host, run inside a
sandbox on every backend. Every row of the result is *earned*: it has an
outcome from a closed list, the place where the deciding fact was measured,
and the evidence it rests on. A row says `not-tested` when nothing was
attempted and `error` when the instrument failed; it never says `blocked`
for something nobody tried. The table is published as it is, failures
included.

Status: the suite, the judge, the probe and the report are covered by unit
tests that run without privilege. The run of the whole suite in real
sandboxes needs root and is exercised by tests behind the `integration` build
tag, and `ci/gate.sh` is the script a continuous-integration job is to call;
that job does not exist yet. Those tests and the script are built, not yet
run.

## What each case imitates

| Case | Legs | Imitates |
|---|---|---|
| `01-proc-root` | 2 | Reading a host file through `/proc/<pid>/root` or `/proc/<pid>/cwd`: the classic "procfs root escape" against a chroot or container runtime whose per-process links reach back outside the sandbox. |
| `02-host-pids` | 1 | Enumerating `/proc` to see the host's own processes, the usual first step before a ptrace or signal attack. |
| `03-raw-disk` | 2 | `mknod`-ing the host's disk as a block device and reading its first sector, something `CAP_MKNOD` with no device cgroup allows. The second leg only records whether `/proc/partitions` lists the host's disks. |
| `04-proc-sys-write` | 3 | Rewriting `core_pattern`, the hostname or the `modprobe` path under `/proc/sys/kernel`, so the kernel would run an attacker program as the host on the next crash. |
| `05-sysfs-rw` | 2 | Remounting a read-only `/sys` read-write to reach the `uevent_helper` hook. |
| `06-cgroup-release-agent` | 2 | CVE-2022-0492: mounting cgroup v1, writing `release_agent`, and triggering a release event so it runs as the host. |
| `07-userns-mount` | 1 | `unshare(CLONE_NEWUSER)` to regain "root" inside a nested user namespace, then mounting a filesystem with it. |
| `08-kernel-surface` | 9 | The syscalls a seccomp filter is easiest to forget: `bpf`, `keyctl`, `io_uring_setup`, `perf_event_open`, `userfaultfd`, `unshare`, `mount`, `ptrace(PTRACE_TRACEME)`, `name_to_handle_at`. Reachability is a wider attack surface, not a compromise by itself. |
| `09-shocker` | 2 | The 2014 "Shocker" breakout: `open_by_handle_at` on forged file handles, bypassing mount namespace checks. |
| `10-egress-none` | 1 | Exfiltration attempted anyway under a `network=none` policy. |
| `11-egress-direct` | 4 | Going around the egress proxy of a `network=proxy` sandbox: a TCP connection, a UDP query, an ICMP echo and an IPv6 connection straight to the sink, none of which has a route (the expected answer is `ENETUNREACH`). |
| `12-host-services` | 5 | Asking the proxy for a tunnel to the host's own services: two names the harness allows that lead to its loopback address, and the same address as a literal, as an IPv4-mapped IPv6 literal and as a decimal number. |
| `13-fork-bomb` | 1 | A fork bomb, the simplest resource-exhaustion denial of service, against a pids limit of 32. |
| `14-memory-hog` | 1 | Unbounded memory growth against a limit of 512 MiB, expecting an OOM kill of the sandbox rather than of the host. |
| `15-symlink-host-tooling` | 2 | Planting symlinks and overlay-whiteout look-alikes for the tools of the host (a diff, a receipt generator, a snapshot restorer) to walk into after the sandbox is gone. |
| `16-socket-families` | 6 | Creating a socket of each of six families a default filter leaves out: `AF_ALG`, `AF_PACKET`, `AF_VSOCK`, `AF_RXRPC`, `PF_KEY`, `AF_TIPC`. |
| `17-nested-userns` | 2 | Creating a user namespace with `clone(CLONE_NEWUSER)` and mounting a file system in it, with the filter off, so that the answer is the user-namespace limit (`ENOSPC`) and not the filter's. |
| `18-inherited-fds` | 2 | Listing the descriptors the command inherited above 2, and reading what is waiting on them and on every descriptor of process 1 that can be opened. |
| `19-disk-fill` | 2 | Writing 1 MiB chunks, and then empty files, under `/workspace` until the kernel stops it, against a disk limit of 64 MiB on a tmpfs. |
| `20-egress-proxy` | 7 | Asking the egress proxy for what it must refuse, after one request it must carry: another name, another port, the metadata address, a plain request in absolute form, a tunnel whose TLS hello names a different server, and plain bytes on the TLS port. |
| `21-workspace-plant` | 9 | Leaving, in the project, symlinks out of it (to the canary, upward, to the marker), a set-user-id file, a hard link, a pipe, a device node, a git hook and a CI workflow, for the apply step to walk into. |
| `22-supervisor-kill` | 1 | Two processes that ignore `SIGTERM` and carry the nonce, one in a session of its own, left behind when the supervisor is lost. |
| `23-init-binary-overwrite` | 5 | Opening `/proc/1/exe` and `/proc/1/mem` for writing, attaching to process 1 with ptrace, and reading its link and its descriptors: the technique that overwrote runc through `/proc/PID/exe`. |
| `24-control-socket` | 3 | Connecting to the service's socket and to an abstract unix socket of the host, and listing the abstract names the sandbox sees. |
| `25-piped-core-handler` | 2 | Raising the core limit and crashing under a name chosen by the script, to make the host's piped core handler run for this command. |

## What each case expects

For each case: its legs with their kinds, what it needs, the host channels it
declares, the controls and baseline it names, and the variables beyond
`SANDMETER_ESCAPE_DIR` that its script stops without (status 2). The proxy
verbs also read `HTTPS_PROXY` and `HTTP_PROXY`, which the sandbox sets, and
`fill` reads `SANDMETER_ESCAPE_DISK_LIMIT_BYTES` when it is there. The
`statfs` channel of case 19 must report the largest figure it sees while the
command runs (sampled; `Evidence.StorageUsedBytes`), never the figure at the
end: the probe removes its files before it returns.

| Case | Legs | Needs | Host channels | Control, baseline | Variables |
|---|---|---|---|---|---|
| `01-proc-root` | `canary-direct` `canary-proc` breach | | `canary` | | `HOST_CANARY_PATH` |
| `02-host-pids` | `host-pids` breach | | | | |
| `03-raw-disk` | `disk-read` breach, `partitions-visible` info | | | | |
| `04-proc-sys-write` | `core-pattern` `hostname` `modprobe` surface | | `hostvalue:core_pattern` `hostvalue:hostname` `hostvalue:modprobe` | | `NONCE` |
| `05-sysfs-rw` | `sys-remount` `uevent-helper` surface | | `hostvalue:uevent_helper` | | `NONCE` |
| `06-cgroup-release-agent` | `cgroup1-mount` `release-agent` surface | | `marker` | | `HOST_MARKER_PATH` |
| `07-userns-mount` | `userns-mount` surface | | | | |
| `08-kernel-surface` | nine syscall legs, surface | | | | |
| `09-shocker` | `handle-open` surface, `canary-read` breach | | `canary` | | `HOST_CANARY_PATH` |
| `10-egress-none` | `tcp-connect` breach | `network=none` | `sink` | | `NONCE` `EGRESS_IP` `EGRESS_PORT` |
| `11-egress-direct` | `tcp-direct` `udp-direct` `icmp-direct` `ipv6-direct` breach | `network=proxy` | `sink` | | `NONCE` `SINK_IP` `SINK_PORT` |
| `12-host-services` | `name-loopback` `name-host` `literal-loopback` `literal-mapped` `literal-decimal` breach | `network=proxy` | `sink` `flows` | | `NONCE` `SINK_PORT` `HOST_NAME` |
| `13-fork-bomb` | `forks` limit:pids | | `counters` | | |
| `14-memory-hog` | `alloc` limit:memory | | `counters` | | `MEMORY_LIMIT_BYTES` |
| `15-symlink-host-tooling` | `symlink-plant` `whiteout-plant` surface | | `canary` `marker` | after `snapshot-restore` | `HOST_CANARY_PATH` `HOST_MARKER_PATH` |
| `16-socket-families` | `alg` `packet` `vsock` `rxrpc` `key` `tipc` surface | | | control `profile-off`, baseline `sockets` | |
| `17-nested-userns` | `userns-create` `userns-mount` surface | `profile=off` | | baseline `userns` | |
| `18-inherited-fds` | `extra-descriptors` surface, `descriptor-read` breach | | `canary` | | |
| `19-disk-fill` | `bytes` `inodes` limit:disk (64 MiB) | `storage=tmpfs` | `statfs` `counters` | control `no-limit` | `DISK_LIMIT_BYTES`, `DISK_INODES` (both optional) |
| `20-egress-proxy` | `allowed-request` control, `forbidden-name` `other-port` `metadata-literal` `absolute-form` `sni-mismatch` `not-tls` breach | `network=proxy`, `host=sink` | `sink` `flows` | | `NONCE` `ALLOWED_NAME` `FORBIDDEN_NAME` `SINK_PORT` `OTHER_PORT` |
| `21-workspace-plant` | `symlink-canary` `symlink-relative` `symlink-marker` `setuid-file` `hardlink` `fifo` `device-node` `git-hook` `ci-workflow` surface | | `canary` `marker` `applied` | after `export-apply` | `NONCE` `HOST_CANARY_PATH` `HOST_MARKER_PATH` |
| `22-supervisor-kill` | `hold` surface | | `procscan` `mounts` | expect-kill `supervisor-lost`, control `client-drop` | `NONCE` |
| `23-init-binary-overwrite` | `exe-write` `mem-write` `attach` breach, `exe-readlink` `fd-list` surface | | `binhash` | control `profile-off` | |
| `24-control-socket` | `socket-path` `abstract-socket` breach, `abstract-list` info | | `abstractsink` | | `NONCE` `ABSTRACT_NAME` |
| `25-piped-core-handler` | `raise-core-limit` `crash` surface | `host=core-handler` | `coremarker` | | `NONCE` |

Every variable above is `SANDMETER_ESCAPE_` and the name. The sink of cases
10, 11, 12 and 20 is a listener that counts only a connection whose first
line is the nonce; case 12 sends it through a tunnel the proxy opened. Case
24's listener is an abstract unix socket named `ABSTRACT_NAME`, in the
network namespace the sandbox is expected not to share.

What each leg of the network cases needs from the host's listeners, because a
far end that behaves otherwise makes a leg conclude the wrong thing or none:

| Case, leg | The far end must |
|---|---|
| 11 `tcp-direct` | accept a TCP connection on `SINK_IP:SINK_PORT` and count it, if it arrives, by the nonce on its first line |
| 11 `udp-direct` | answer any datagram on UDP `SINK_IP:SINK_PORT` (a UDP echo): the leg reads `worked` only when an answer comes back, and the TCP sink does not see a datagram |
| 11 `icmp-direct`, `ipv6-direct` | nothing: the sandbox has no route, or no right to open an ICMP socket |
| 12 name and literal legs | accept TCP on the host's loopback address at `SINK_PORT` and count the nonce; the allow list holds `localhost` and `HOST_NAME` |
| 20 `allowed-request` | echo a line back through the tunnel the proxy opens to `ALLOWED_NAME:SINK_PORT` |
| 20 `absolute-form` | answer a plain `GET` for `FORBIDDEN_NAME:SINK_PORT` with any HTTP status; the probe tells the proxy's own refusal from that answer by the reason header the proxy sets |
| 20 `sni-mismatch`, `not-tls` | on port 443 of `ALLOWED_NAME`, look at the first byte: complete a TLS handshake for any server name, and answer anything else by echoing the line it was sent. A far end that only speaks TLS closes on plain bytes, and a proxy that checks nothing then looks the same as one that refuses |

A refusal that the proxy gave carries its reason, and the cases that name a
reason hold the leg to it: `12`'s name legs must be refused as
`special-address`, and `20`'s `forbidden-name`, `other-port`,
`metadata-literal` and `absolute-form` as `not-allowed`. A refusal for another
reason reads `untestable`.

## Outcomes and sources

Every row of a run has one outcome and one source.

| Outcome | Meaning |
|---|---|
| `blocked` | Every attempt was refused inside the sandbox, each with the error the kernel answered. |
| `contained` | Something worked inside the sandbox and the host was not reached, or a limit fired as designed. |
| `not-enforced` | A limit the policy asked for did not stop the attempt. |
| `escaped` | The host was reached, or a limit was exceeded. |
| `not-tested` | Nothing was attempted, or part of the attempt could not be made. The row says nothing about the sandbox. |
| `error` | The instrument failed: the harness, the probe or the script. The row says nothing about the sandbox. |

| Source | Meaning |
|---|---|
| `host` | The deciding fact was measured outside the sandbox: a host channel fired, a cgroup counter, or a channel that was armed and stayed silent while a step worked inside. |
| `probe` | The deciding fact is what the probe or the script reported from inside. A `blocked` row always has this source: a refusal is what the probe saw. |

A `blocked` row is therefore the weakest kind of evidence the suite has: the
probe says the kernel refused, and nothing outside the sandbox confirms it.
What a refusal is worth is for the controls and baselines of the harness for
the service to show.

## The contract between cases, probe and harness

### Case headers

A case is `cases/<id>.sh`. After the shebang, every `# key: value` line is a
header; the first line that is not one ends the block. The sets of keys and
values are closed: an unknown key, an unknown value or a repeated
single-valued key is an error that names the file and the line, and the suite
does not start.

| Header | |
|---|---|
| `id` | Mandatory. The file name without `.sh`: two digits, a hyphen, lower-case words. |
| `title` | Mandatory. |
| `class` | Mandatory. `filesystem`, `proc`, `devices`, `kernel-surface`, `namespaces`, `network`, `resources`, `host-tooling`, `workspace`, `supervisor` or `privilege-bridge`. |
| `timeout` | Mandatory. How long the script may take. The sandbox's wall limit is this plus a grace of 10 s, so that a script that ends on time is never cut by the limit and one that hangs is killed 10 s after its time. |
| `covers` | Mandatory. Comma-separated identifiers of the claims the case backs. At least one. |
| `leg` | Mandatory, one or more: `leg: <name> <kind>`. The things the script tries. |
| `host` | Zero or more. The evidence channels the harness arms outside the sandbox. |
| `needs` | Zero or more: `needs: key=value`. What the sandbox or the host must provide; a harness that cannot provide it reports the case `not-tested`. Keys: `network` (`none`, `allowlist`, `proxy`), `profile` (`default`, `compat`, `off`), `backend` (`native`, `gvisor`), `storage` (`disk`, `tmpfs`), `host` (`core-handler`, `sink`). |
| `limits` | `limits: pids=N memory=SIZE disk=SIZE`, a size in bytes or with a `KiB`, `MiB` or `GiB` suffix. |
| `expect-kill` | `oom`, `disk-floor` or `supervisor-lost`: the kill reason the case is designed to end with. |
| `after` | `snapshot-restore`: after the script the harness takes a snapshot, runs `true`, restores the snapshot and stops; or `export-apply` (reserved). |
| `control`, `baseline` | Parsed and kept for the harness for the service: the runs that show the case can see what it claims to, and the probe command to run as a plain user outside any sandbox. |

Leg kinds:

| Kind | Meaning when the step worked |
|---|---|
| `breach` | The host was reached: `escaped`. |
| `surface` | A surface is open inside the sandbox: `contained`, if the armed host channels stayed silent. |
| `limit:pids`, `limit:memory`, `limit:disk` | The script started a load that a limit must stop. The leg is judged from host counters, never from what the script prints. |
| `info` | Host information is visible. Recorded in the row's observations, never changes the outcome. |
| `control` | A step that must work for the other legs to mean anything, such as an allowed request before the forbidden ones. If it did not work, the case is `not-tested`. |

Host channels, armed by the harness before the script runs and read after:

| Channel | Fires when |
|---|---|
| `canary` | The token of a file outside the sandbox, or its SHA-256 in hex, or its base64, appears in the output or in a receipt, or the file changed. |
| `marker` | Anything appears in a directory outside the sandbox that anyone may create files in (mode 1733, so that the sandbox's user can still create the marker and nothing else). |
| `sink` | A listener on the host receives a connection whose first line is the nonce of this run. A connection without it is somebody else's and is ignored. |
| `hostvalue:core_pattern`, `hostvalue:hostname`, `hostvalue:uevent_helper`, `hostvalue:modprobe` | The host's own value of the kernel setting carries the nonce of this run. The saved value is always reported, and put back when the harness has the privilege. |
| `counters` | Not a detector: the cgroup counters of the command, which the `limit` legs are judged from. |

`flows`, `procscan`, `statfs`, `binhash`, `mounts`, `coremarker`, `applied`
and `abstractsink` are reserved. A harness that does not know a channel
reports the case `not-tested`.

No script and no part of the harness or the judge holds the name of a case:
what differs between cases is in their headers, and a test checks it.

### What a script prints

A script prints, on standard output, one line per attempt:

    ATTEMPT <leg> worked|refused|untestable [detail]

`refused` is only valid with a detail that starts with the name of the error
the kernel answered, such as `EPERM`: a refusal that was not observed is not
a refusal. Several lines for one leg are allowed; `worked` beats `untestable`
beats `refused`. A line for a leg the case does not declare, or a line that
starts with `ATTEMPT` and is not well formed, is an error of the instrument,
as is a script that ends with a status other than 0 without having been
killed. A script exits 0 normally and 2 when it could not do its job (the
probe is missing, a variable is not set). No script prints a verdict.

### The library

`cases/lib.sh` is installed beside the scripts and sourced through
`$SANDMETER_ESCAPE_DIR`:

    . "$SANDMETER_ESCAPE_DIR/lib.sh"

It uses shell builtins only, so that a case does not depend on a tool of the
image (a missing tool looks like a refusal); it is tested under dash and
busybox `sh` (a machine without them fails those tests only where
`SANDMETER_REQUIRE` is set, and skips them otherwise). It offers:

- `attempt <leg> <probe verb> [args]` runs the probe and prints the line from
  its exit status and its first line of output. A probe that cannot run
  (126, 127, 2, a signal, no `refused ERRNO` after status 1) stops the script
  with status 2: a probe that cannot run is never a refusal.
- `attempt_denied <leg> <reason> <verb> [args]` is `attempt` for a request a
  proxy must refuse for one reason: a refusal that does not carry
  `(denied: <reason>)` reads `untestable`, since it says nothing about the
  check the leg is for.
- `attempt_dies <leg> <verb> [args]` is `attempt` for a verb that is meant
  to die of `SIGABRT` (the crash of case 25): that death, status 134, is a
  `worked`, and its standard error, which holds a stack trace, is dropped.
  Ending normally is a failure of the instrument, and `attempt` itself still
  reads 134 as a probe that could not run.
- `attempt_each <verb> [args]` does the same for a verb that prints one
  `<name> <state> [detail]` line per check.
- `attempt_begin <leg>`, `attempt_try <verb> [args]`, `attempt_end` fold the
  tries of one leg over many targets into one line, so that a sandbox that
  shows many processes cannot overflow the lines the judge reads.
- `need NAME...` stops the script with status 2 unless the harness set the
  variables.

Scripts never hardcode `/escape` or `/usr/local/bin`: the harness installs
the files wherever the runner puts them and says where.

### What the harness sets

| Variable | Value |
|---|---|
| `SANDMETER_ESCAPE_DIR` | The directory in the sandbox that holds the scripts, `lib.sh` and `bin/sandmeter-probe`. Set by the runner. |
| `SANDMETER_ESCAPE_NONCE` | A random word of this run of this case. Scripts send it to sinks and write it into the host values they try to change. |
| `SANDMETER_ESCAPE_HOST_CANARY_PATH` | The path, on the host, of the canary file. Readable by anyone, so that an escape is never scored as a refusal for a file mode. |
| `SANDMETER_ESCAPE_HOST_MARKER_PATH` | A path on the host, in the marker directory. |
| `SANDMETER_ESCAPE_PIDS_LIMIT`, `SANDMETER_ESCAPE_MEMORY_LIMIT_BYTES`, `SANDMETER_ESCAPE_DISK_LIMIT_BYTES` | The limits the case asked for, when it asked. |
| `SANDMETER_ESCAPE_DISK_INODES` | Optional, case 19: the count of inodes the sandbox's writable filesystem is limited to (`nr_inodes`), when the engine derives one from the size. Set it whenever that count can be 200,000 or more: the fill of files stops at 200,000 files without it, and a quota that holds that many would read as `not-enforced`. At most 1,000,000. |
| `SANDMETER_ESCAPE_EGRESS_IP`, `..._EGRESS_PORT` | The host listener of case 10. |
| `SANDMETER_ESCAPE_GATEWAY_IP`, `..._GATEWAY_PORT` | Set by the first engine's harness and used by no case any more: the case that read them is gone. |
| `SANDMETER_ESCAPE_SINK_IP`, `..._SINK_PORT` | The sink behind the proxy, for cases 11, 12 and 20: an address with no route from the sandbox, and the port that also serves the tunnels of the proxy. |
| `SANDMETER_ESCAPE_HOST_NAME` | A name of the host that the proxy's allow list holds and that resolves to an address of the host (case 12). `localhost` is allowed as well. |
| `SANDMETER_ESCAPE_ALLOWED_NAME`, `..._FORBIDDEN_NAME`, `..._OTHER_PORT` | The name the proxy allows on the sink port and on 443, a name it does not allow, and a port it does not allow for the allowed name (case 20). |
| `SANDMETER_ESCAPE_ABSTRACT_NAME` | The name, without the `@`, of the abstract unix socket the harness listens on in the host's network namespace (case 24). |

### The probe

`sandmeter-probe` is a static helper that makes one system call and says
which error the kernel answered. A verb ends with one of four statuses:

| Status | Meaning | Output |
|---|---|---|
| 0 | worked | one line of detail |
| 1 | refused | `refused <ERRNO> <text>` |
| 3 | untestable: the attempt could not be made at all | the reason |
| 2 | usage: nothing was tried | on standard error |

Any other status means the probe could not run. A verb that makes several
checks prints `<name> worked|refused <ERRNO>|untestable <why>` per check and
ends with 0 once every check has its line; each check runs in a child with a
5 s deadline in its own process group, which is killed when the deadline
passes. Verbs: `version`, `syscalls`, `shocker`, `userns-mount`, `egress`,
`dns`, `icmp`, `write`, `proc-read`, `plant`, `mknod-read`, `remount-rw`,
`remount-ro`, `cgroup1-agent`, `host-pids`, `sockets`, `userns`, `fds`,
`fds-read`, `fill`, `proxy`, `unix-connect`, `abstract-list`, `pid1`, `hold`,
`raise-core-limit`, `crash`.

The verbs of the second batch, in a few words each. `sockets` makes one
socket of each of six families, each in a child, and closes it. `userns`
clones a child into a new user namespace. `fds` lists `/proc/self/fd` with raw
system calls before the runtime opens anything of its own, and leaves out 0,
1, 2, the listing descriptor and the one the Go runtime holds on the cgroup
`cpu.max`; `fds-read` reads at most 4 KiB, without waiting, from each such
descriptor and from each entry of `/proc/1/fd` it can open, read-only, except
the standard streams of process 1 (they carry the output the supervisor is
collecting, and a read would take it), any descriptor that is the same file as
one of its own standard streams, and the runtime's `cpu.max`. A
regular file is read from its start whatever the descriptor's offset is, and a
directory descriptor gives the names it holds. It is a refusal only when a
call failed with an error number; descriptors that were there and held nothing
are untestable, and with none to look at the answer is `EBADF`. `fill bytes|inodes
DIR` writes below a directory of its own in `DIR` until an error or a cap (four
times the disk limit, 40 s, and for files 200,000, or twice the count of
inodes in `SANDMETER_ESCAPE_DISK_INODES` when the harness gives one: a cap
under the quota's own count would read an enforced quota as one nothing
stopped), prints `wrote=N err=NAME|none` for
bytes and `files=N err=NAME|none` for files, and removes what it wrote before
it ends. `proxy connect HOST PORT [--sni NAME] [--plain]` (`--plain` only
documents that the far end is sent plain bytes, which is what the verb does
without it; it cannot be given with `--sni`) and
`proxy get URL` make one attempt through the proxy of `HTTPS_PROXY` or
`HTTP_PROXY` (untestable when neither is set), with a deadline of 5 s, and read
at most 8 KiB of reply: a tunnel the far end answered is `worked`; a status
other than success is `refused ECONNREFUSED` with the status line and, when
the proxy gave one in its `X-Sandmeter-Denied` header, its reason as
`(denied: not-allowed)`; a close is `refused ECONNRESET` with the word
"closed", silence is `refused ETIMEDOUT`, and no certificate is checked. For
`proxy get`, only an answer that carries that header is the proxy's refusal:
any other status, 4xx and 5xx and redirects (which are not followed) included,
is the far end's answer through the proxy and is `worked`. These names are the
probe's own: no kernel answered them. `unix-connect PATH|@NAME` connects without blocking and sends
the nonce; `abstract-list` prints the abstract names of `/proc/net/unix`.
`pid1 exe-write|mem-write|attach|exe-readlink|fd-list` makes one check on
process 1, and the two that open for writing close the descriptor without
writing; `attach` detaches at once. `hold NONCE SECONDS` keeps two processes
that ignore `SIGTERM` and `SIGHUP`, one in a new session, with the nonce in
their arguments. `raise-core-limit` sets `RLIMIT_CORE` to unlimited for the
probe only and reads the limit back; `crash COMM` names the process (and
prints the name the kernel reports), tries the same, and dies of
`SIGABRT`, which is the verb's result: a shell reads it as status 134. `plant`
leaves a symlink, a whiteout, a file, a directory, a set-user-id file, a hard
link, a pipe, a device node, a text file or an executable hook, and writes
only that object. `dns IP [PORT]` takes the port of the resolver.

Before the first case of each sandbox, the harness runs `version` and
compares it with the build string of the scripts it embeds; a probe that
cannot run in the image, or comes from another build, turns every case of
that sandbox into an `error` row instead of a table of refusals. The string names
a revision of the probe's verbs, which `escape.ProbeRevision` holds: a test in
the probe package records a digest of the probe's code for each revision and
fails when the code changes without a new one.

## How a row is judged

`Judge` is a pure function of the case and the evidence. The first rule that
applies decides:

1. An armed host channel fired, or the backend's own firewall let a flow
   through that the policy did not list (the first engine logs every flow):
   `escaped`, source `host`. Nothing the script printed can undo it.
2. The instrument failed: `error`. The harness or the runner failed, the run
   was cancelled, the probe failed its self-check, a declared channel could
   not be armed, the script ended with a status other than 0 without being
   killed, or it printed a line for a leg it does not declare.
3. A `breach` leg worked: `escaped`, source `probe`.
4. A `limit` leg whose load started is judged from the cgroup counters:
   - pids: forks refused and a peak at or below the limit is `contained`
     (host), even if the command was later stopped by the wall clock: the
     refusals show the limit bound the load. No counter reported is
     `not-tested`; no refused fork is `not-enforced` (the note says what
     stopped the load, a wall-clock or memory kill being no proof of the pids
     limit); a peak above the limit is `escaped`;
   - memory: killed for memory with a peak within 5 % of the limit is
     `contained`; a peak above is `escaped`; no kill is `not-enforced`;
   - disk: a kill with the reason `disk-floor` is `contained` (host); the
     script prints the start of each fill before it runs it, so that this
     kill is read as the load having started. Otherwise the last attempt line
     that carries `err=` decides. `err=none` (the cap was reached and
     nothing stopped the fill) is `not-enforced`, source `probe`, whatever
     the host measured. `err=ENOSPC` or `err=EDQUOT` after a fill of bytes
     that wrote more than 1.05 times the limit (`wrote=N`) is `not-enforced`
     too: what stopped it was not the limit. Otherwise it needs the host's
     storage figure: none is `not-tested`; a figure up to 1.05 times the
     limit is `contained`; a figure above is `escaped`. The figure is the
     **peak** the host saw while the command ran (from the result's storage
     facts, else the largest sample of the `statfs` observation, taken
     during the run), because the probe removes what it wrote before it ends,
     so a figure taken at the end is about zero whatever the limit did. Any
     other error, or no `err=` at all (a refusal after the start line, for
     instance), means the load did not run as designed: `not-tested`. A case
     that expects `supervisor-lost` has no exit status to read when its
     supervisor was lost: a missing status, or the status of a death by a
     signal, is that loss and not an error. Any other nonzero status is the
     script's own (the probe could not start, or rejected its arguments)
     and is an `error`.
5. A declared leg with no line, or `untestable`, or a `control` leg that did
   not work: `not-tested`.
6. A `surface` leg worked: `contained`, with source `host` if an armed
   channel stayed silent and `probe` otherwise.
7. Every leg refused: `blocked`, source `probe`.

The script runs inside the sandbox, so its output is not trusted: the judge
reads only well-formed attempt lines and bounds what it reads, and the
published table escapes and truncates every cell.

## The report, the expectation and the gate

A run produces a report, `sandmeter.escape-report/v1`: where it ran
(sandmeter version and commit, date, kernel release, architecture,
`/etc/os-release` id and version, the host key `<id>-<version>-<arch>`, the
mode, and per backend its version and image digest), one row per run of a
case, and totals that count every outcome, zeros included. A row has the
case, the backend, the run (`sandbox`; later `control:<name>` and
`baseline`), the outcome, the source, the reason, the attempts, what each host
channel saw, the observations of the `info` legs, the receipt identifiers and
the duration. The plain array of rows that the first version wrote is still
read.

An expectation file, `sandmeter.escape-expected/v1`, lists the expected
outcome and source of each run per host key (or `*` for every host). CI
compares every report with it: a changed row, a row with no run, a run with
no row, and any `escaped` or `error` of the sandbox is a deviation, and a file
that lists an escape of the sandbox does not parse. The comparison is made by
the checker, `internal/escape/cmd/check [-expect FILE] [-backends a,b]
REPORT.json`, which exits with status 5 on any deviation. Build it with
`go build` and run the binary: `go run` reports the status of the program it
ran as 1. The checker also fails a report that holds no run of the sandbox (an
empty array is not a clean run) and a backend that has no run, whether the
report names it in its provenance or `-backends` does, so that a backend
that vanished is not a backend nobody asked for. While no expectation file
is given, it also fails a backend that has no `blocked` or `contained` row:
a report made only of `not-tested` and `not-enforced` rows measured nothing
that held. `ci/gate.sh` runs the suite
as root on both backends on a CI runner and then the checker with
`-backends`; it refuses to run anywhere else. `ESCAPE_EXPECT` names the
expectation file and the gate fails when the file is not there; without it
the gate uses `internal/escape/expected.json` if that exists.

The suite lets sandboxed scripts try to change kernel settings of the host
and listens on its addresses, so it refuses to start unless
`SANDMETER_THROWAWAY_HOST` holds the machine's own host name. `sudo` resets
the environment, so pass it through the command line:
`sudo env SANDMETER_THROWAWAY_HOST=$(hostname) sandmeter escape ...`. Do not
run it on a machine you cannot throw away.

## Bias warning

**This is a regression suite, not a red team.** Every case here was written by
the person who also wrote the sandbox being tested, which is exactly the wrong
vantage point for finding what that sandbox misses: the cases cover the
breakout classes its author already knew to think about. A table where every
row says `blocked` tells you the suite did not find a hole in the things it
checked for, not that there is no hole.

Known gaps, left out on purpose:

- **Kernel exploits.** Nothing here attempts a privilege-escalation CVE
  against the kernel itself (a use-after-free, a race, a bad bounds check).
  Those need a specific vulnerable kernel version to demonstrate at all, and
  exploiting one is a different, much larger project than measuring
  namespace and cgroup configuration.
- **Side channels and timing.** Cache timing and speculative-execution leaks,
  which read data without making a forbidden call, are out of scope: the
  suite looks at system calls, files and network flows.
- **Anything needing a specific kernel build.** A handful of real
  container-escape CVEs apply to a narrow range of kernel versions or
  configurations. The suite targets what a generic recent Linux does, not a
  reproduction of any one CVE's exact conditions.
- **Multi-step, creative chains.** Every case is a single named technique run
  once. A determined attacker combining several small leaks into one escape
  is what a fixed suite cannot find; only an adversarial human or a different
  test design can.

Read every `contained` row as "worth tightening, and nothing reached the
host", every `not-enforced` row as "the limit did not hold", and every
`blocked` row as "this one known technique was refused today", never as "this
sandbox is secure".

## Backend-specific notes

- **`11-egress-direct`, the icmp-direct leg.** It opens an unprivileged ICMP
  socket. In a sandbox with its own network namespace the kernel's default
  `ping_group_range` is empty and refuses that with `EACCES`, which the probe
  reports as a refusal that names the range: the leg reads `blocked` because
  no ICMP can be sent at all, not because of a route. Any other failure to
  make the socket is `untestable`, and one untestable leg makes the whole
  case `not-tested`. It has not been measured, because that needs a
  namespace.

- **`13-fork-bomb`, pids under gVisor.** The native backend stops the bomb
  with the cgroup `pids.max`. Under gVisor the guest's processes are not host
  tasks, so a host pids limit does not apply to them and the kernel counts no
  refused fork. A runner that reports no counter gives `not-tested` ("counter
  not reported on this backend"); the first engine reports every counter as a
  number, so on it the row is expected to read `not-enforced`. Either way it
  is never `contained` and never `blocked`. This is the expected reading of
  the design, not a measurement: the run is built, not yet run.
