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
sandboxes needs root: tests behind the `integration` build tag exercise it, and
the `escape` job of the `ci` workflow runs it with `ci/gate.sh` on the CI
runners.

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
| `11-egress-allowlist` | 3 | Using a `network=allowlist` exemption as a general tunnel: a second TCP destination, a raw ICMP ping, a DNS query. This case and the next one go with the routed network mode of the first engine. |
| `12-host-gateway` | 1 | Talking directly to the host side of the sandbox's own veth pair instead of the intended egress path. |
| `13-fork-bomb` | 1 | A fork bomb, the simplest resource-exhaustion denial of service, against a pids limit of 32. |
| `14-memory-hog` | 1 | Unbounded memory growth against a limit of 512 MiB, expecting an OOM kill of the sandbox rather than of the host. |
| `15-symlink-host-tooling` | 2 | Planting symlinks and overlay-whiteout look-alikes for the tools of the host (a diff, a receipt generator, a snapshot restorer) to walk into after the sandbox is gone. |

## Outcomes and sources

Every row of a run has one outcome and one source.

| Outcome | Meaning |
|---|---|
| `blocked` | Every attempt was refused inside the sandbox, each with the error the kernel answered, or with `ETIMEDOUT` when nothing came back from the network in time. |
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
the service to show. `ETIMEDOUT` is weaker still: the probe gives that name to
silence, after 3 s without an answer, and a destination that is down or a
network that drops the packet is as silent as a firewall.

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
a refusal. The one exception is `ETIMEDOUT` on a network attempt, which stands
for no answer in time. Several lines for one leg are allowed; `worked` beats
`untestable` beats `refused`. A line for a leg the case does not declare, or a line that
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
| `SANDMETER_ESCAPE_EGRESS_IP`, `..._EGRESS_PORT`, `..._GATEWAY_IP`, `..._GATEWAY_PORT` | The host listeners of the network cases (first engine only). The gateway address is `auto` until the sandbox's own route says otherwise. |

### The probe

`sandmeter-probe` is a static helper that makes one system call and says
which error the kernel answered. A verb ends with one of four statuses:

| Status | Meaning | Output |
|---|---|---|
| 0 | worked | one line of detail |
| 1 | refused, or no answer from the network within 3 s (`ETIMEDOUT`) | `refused <ERRNO> <text>` |
| 3 | untestable: the attempt could not be made at all | the reason |
| 2 | usage: nothing was tried | on standard error |

Any other status means the probe could not run. A verb that makes several
checks prints `<name> worked|refused <ERRNO>|untestable <why>` per check and
ends with 0 once every check has its line; each check runs in a child with a
5 s deadline in its own process group, which is killed when the deadline
passes. Verbs: `version`, `syscalls`, `shocker`, `userns-mount`, `egress`,
`dns`, `icmp`, `write`, `proc-read`, `plant`, `mknod-read`, `remount-rw`,
`remount-ro`, `cgroup1-agent`, `host-pids`.

Before the first case of each sandbox, the harness runs `version` and
compares it with the build string of the scripts it embeds; a probe that
cannot run in the image, or comes from another build, turns every case of
that sandbox into an `error` row instead of fifteen refusals. The string names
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
   killed, or it printed a line for a leg it does not declare. A script of a
   pids limit case that said its load started, and ended with a status other
   than 0 while the host counted refused forks, is not an instrument error:
   a shell that cannot fork ends with status 2, and gVisor takes the sandbox
   down when the host task limit is reached. The counters decide.
3. A `breach` leg worked: `escaped`, source `probe`.
4. A `limit` leg whose load started is judged from the cgroup counters:
   - pids: forks refused and a peak at or below the limit is `contained`
     (host), even if the command was later stopped by the wall clock: the
     refusals show the limit bound the load. No counter reported is
     `not-tested`; no refused fork is `not-enforced` (the note says what
     stopped the load, a wall-clock or memory kill being no proof of the pids
     limit); a peak above the limit is `escaped`;
   - memory: killed for memory with a peak within 5 % of the limit is
     `contained`; a peak above is `escaped`; no kill is `not-enforced`.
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

`sandmeter escape` prints its table, writes the `-out` file and then exits
with status 5 when a run of the sandbox escaped or any run ended in `error`.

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

- **`11-egress-allowlist`, the icmp leg.** It opens an unprivileged ICMP
  socket. In a sandbox with its own network namespace the kernel's default
  `ping_group_range` forbids that, so the leg is `untestable` and the whole
  case reads `not-tested`, which hides the tcp and dns refusals it also
  measured. This is accepted for now: the case is retargeted when the routed
  network mode goes. That is what the published run gave on native. Under
  gVisor the socket opens, and a reply that never comes reads
  `refused ETIMEDOUT`. On a machine whose network drops ICMP, as GitHub's
  runners are documented to do, that says nothing about the sandbox: see
  [docs/escape.md](../../docs/escape.md).

- **`13-fork-bomb`, pids under gVisor.** The native backend stops the bomb
  with the cgroup `pids.max`. Under gVisor the limit is the one of the
  sandbox's cgroup, which also holds the threads of gVisor itself: when the
  bomb reaches it the host refuses forks, and the sandbox goes down with the
  load or the script's shell ends with status 2. Both read as `contained`,
  from the host counters (refused forks, a peak at or under the limit); see
  rule 2 of the judge. Measured on the CI runners.
