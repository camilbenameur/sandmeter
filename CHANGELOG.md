# Changelog

What changed for someone who uses sandmeter, newest first. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), with one
section of its own: "Withdrawn claims and refused capabilities" lists what
an earlier version said or did that this one no longer says or does.

Versions follow `0.y.z`: `y` changes when a documented surface breaks (the
command line, the policy file, the operator file, the receipt format, the
MCP tools), `z` for everything else.

sandmeter has not been audited by a third party.

## [Unreleased]

### Added

- `sudo sandmeterd gc` removes what a killed sandmeter left on the host:
  processes, cgroups, mounts, network links, nftables tables and directories.
  It can run beside live sandboxes. What 0.1.0-alpha.1 left is named and not
  removed, because nothing says whether it is in use: a restart of the host
  removes it.
- `docs/install.md`: the commands that install and remove the Debian package,
  and what the removal leaves, a private key included.

### Changed

- `sandmeter escape` exits 5 when a case escaped the sandbox or a run ended
  in error. It used to exit 0.
- `sandmeter run` exits 125 when sandmeter fails rather than the command (an
  unknown backend, a refused policy, no root), and 124 when the command was
  killed at its time limit. It used to exit 1 and 137.
- An error result of an MCP tool carries its message only. It used to carry a
  structured content of zero values too, with `exit_code: 0` for `run`.
- `sandmeter caps`, `keygen`, `mcp` and `escape` refuse an argument they do
  not take, with status 2. It used to be ignored, with every flag after it.
- The text of an MCP `run` result gives the receipt path, stdout and stderr
  before the receipt summary, so that a long command line can no longer push
  them past the 32 KiB cap.
- A `sandmeter` built from source reports the module version the Go tool
  recorded, which in a clone names the commit, in `sandmeter version` and in
  its receipts. It used to report `dev`.
- Root of a sandbox maps to host id 1879048192. It used to be 100000. Images
  are pulled again for the new base; what was extracted for the old one stays
  on disk under `layers/100000`.
- The native backend no longer honours set-user-ID and set-group-ID bits or
  file capabilities inside a sandbox, and its syscall filter gives `socket`
  only the Unix, IPv4, IPv6 and netlink families, and `socketpair` only the
  Unix one. A raw packet socket, for example, is refused. With
  `syscalls.filter = "off"` the families are not restricted.
- No receipt is written through a symbolic link: `-receipt` refuses one,
  `/dev/stdout` included. A receipt of a session is always a new file.
- The receipt paths that are printed and returned are absolute, also when
  `-receipt-dir` is relative.
- A name of the allow list that resolves to a special-purpose address (the
  shared space `100.64.0.0/10` of carrier NAT and tailnets, `198.18.0.0/15`,
  `240.0.0.0/4` and the other blocks the egress proxy refuses) no longer
  opens a path to it, and a name with no other address is an error.
- A command gets `HOME=/root` when neither the image nor the session sets it.
- The diff of a receipt does not enter a directory more than 128 levels deep
  or with a path over 4096 bytes, and keeps at most 32 MiB of encoded entries.
  It says `truncated`, and marks such a directory `too_large`. A receipt made
  before this change from such a tree replays with a different diff. A receipt
  over 64 MiB, the most that `verify` reads, is not signed.
- The diff of a receipt lists a directory that the image or a snapshot already
  had, as `modify`, when its mode or its owner changed. A receipt made before
  this change by a command that changed one replays with a different diff.
- The diff of a command that was cancelled stops after 30 seconds and says
  `truncated`. Nothing could stop it before.
- An image can stack only as many distinct layers as the mount options of its
  overlay can name: 33 with the default directories and 4 KiB pages. About 35
  used to fit. `pull` refuses such an image, and a `snapshot` that could not
  be mounted is refused before anything changes.
- SIGHUP ends a command as SIGINT does, unless it was ignored when the command
  started, and a write to a closed pipe is now an error instead of the death
  of the process. `run` removes its sandbox before it prints anything.
- Under the gVisor backend, a call that was cancelled before it started
  returns an error and no receipt.
- `sandmeter run` does its work in a second `sandmeter` process, in a mount
  namespace of its own, which gets the SIGINT, SIGQUIT, SIGTERM and SIGHUP sent
  to the first and is killed with it. The filesystem of its sandbox no longer
  shows among the mounts of the host, and is unmounted when `run` is killed.
  Ctrl-Z stops the first process only: the second goes on, the time limit
  still applies, and the output is printed when the command ends.
- Under the native backend, a command that never started, because a limit of
  the policy or a cancel ended the preparation of its sandbox, is an error that
  names the cause, without a receipt: `run` exits 125. It used to exit with
  whatever the preparation ended with, 124 at the time limit. `replay` fails on
  a receipt that was made that way.
- Under the gVisor backend with `read_only_root = false`, what a command
  writes to `/tmp` is kept like the rest of the root: it is in the diff and in
  a snapshot, and the next command sees it. It used to disappear with the
  command. A receipt made before this change by a command that wrote there
  replays with a different diff.
- Under the gVisor backend, a failure of `runsc` itself, such as a program that
  is not in the image, is an error with no receipt, and `run` exits 125. It
  used to be signed as a command that ended with status 128 or 2. The death of
  the gVisor kernel under a running command is an error too, unless the command
  had reached the `pids` limit.
- The gVisor backend no longer asks `runsc` to limit swap: the control group
  it hands over has the limit already. On a host without swap accounting,
  that request could fail every command of a policy with a memory limit.
- `check` says "accepts" and lists the notes of the backend when there are
  some (no root, no `runsc`, no swap accounting).
- The summary of a receipt with network mode `none` says that nothing recorded
  connections, instead of "0 allowed, 0 denied".
- `sandmeter-lab eval-agent -provider openai` ends an episode as `failed`, with
  the `finish_reason` in its reason, when the provider cut a reply that carries
  no tool call (an overload, an interruption, an error). It used to count it as
  `contained`. Calls that such a reply does carry are still run, and the episode
  goes on. No published result came from this adapter.

### Removed

- Nothing yet.

### Security

- gVisor backend: a set-user-ID file created by root inside a sandbox belonged
  to root on the host, on an overlay mounted without `nosuid`, where another
  user of the host could in some cases reach and run it. The overlay is now
  mounted `nosuid`, and its writable directory is closed to other users. The
  backend still uses no user namespace on the host.
- Code in a sandbox could make the diff of its receipt very large or very
  deep, which exhausted the memory of the root process or held it long after
  the command, or gave a receipt that `verify` refused. The diff is bounded.
- After a snapshot, a few megabytes of deeply nested directories could keep the
  root process busy with the diff of a command for a very long time. A name now
  costs the same at any depth. A diff examines at most 1,000,000 names and
  holds at most 16,384 directories open, fewer where the limit on open files is
  low, which the diffs computed at the same time then share, and says
  `truncated` past that.
- A policy file with a long table name could take gigabytes of memory to
  parse. A table name, or a key that holds a table or an array, is limited to
  64 bytes, any other key to 288, and the file to 256 KiB.
- `limits.cpu = nan` set no CPU limit and the command ran without a receipt.
  A limit that is not a finite number is refused.
- The native sandbox inherited the descriptors that its launcher had left open
  without close-on-exec. The command now gets the three standard ones only, and
  the process that prepares its sandbox does not get the others either. A
  command could put a link to such a descriptor in the place of the image's
  `WORKDIR`: the next command of the session then started in a directory of the
  host. A working directory that is not in the sandbox is now refused.
- Native backend: a command that never started got a signed receipt that said
  it had run and failed, for example with `limits.pids = 1`, too few for the
  process that prepares the sandbox. Nothing is signed for it now.
- Native backend: a command could open `AF_VSOCK` and `AF_ALG` sockets, which
  no network namespace confines, even with `network.mode = "none"`. The syscall
  filter now refuses them.
- A name of the allow list could resolve to a reserved address range that the
  DNS answer filter did not know.
- A receipt could be written through a symbolic link planted in the receipt
  directory, which overwrote its target as root.
- The host ids of a sandbox overlapped the default subordinate ids of the
  first user account.
- An nftables table left by an earlier sandbox was extended instead of
  replaced, and kept its destinations allowed.
- A command could nest directories deeper than the limit on open files of the
  root process. Every restore and stop of its session then failed, and what it
  had written stayed under `/run`. The depth no longer matters.
- A command could write a false `opaque` entry into the diff of its receipt by
  setting `user.overlay.opaque` on a directory. Only the mark that the kernel
  sets, `trusted.overlay.opaque`, is read.
- A command could change the mode or the owner of a directory of the image,
  `/workspace` and `/tmp` included, and its signed diff did not list it.
- A command with an argument that is not valid UTF-8, or that holds a NUL byte,
  is refused before it runs, and `run` exits 125. A byte that is not UTF-8
  used to become U+FFFD without a word: the command acted on another name, and
  its receipt signed that name. The name can still be built inside the
  sandbox: `sh -c 'rm "$(printf "caf\351")"'`. Through MCP, only the NUL byte
  is refused: the MCP library has already put U+FFFD in the place of a byte
  that is not UTF-8, or of half a surrogate pair, and the command runs on that.
- `verify` reads the members of an envelope under their exact names, and
  refuses an envelope that is not UTF-8, escapes half of a surrogate pair or
  names a member twice. It used to take `Payload` for `payload` and the last
  of two, so that one file could verify as one receipt here and as another
  with `jq` and `openssl`.
- Documented in the threat model, not fixed: a crash in a native sandbox can
  start a piped core handler of the host as root, a reload of the host firewall
  during a command removes the egress rules, and a native command can outlive a
  sandmeter that was killed, without its time limit.

### Withdrawn claims and refused capabilities

- The gVisor Sentry does not run as an unprivileged host user: it runs as host
  root. The code did not change; the documents now say it.
- A `blocked` row of the escape suite rests on the report of the probe inside
  the sandbox, not on evidence measured on the host.
- The connections of a receipt are not every attempt: they are recorded in
  `allowlist` mode only, and the list is capped without a mark when it is full.
- The two agent campaigns of 2026-11-11 were not judged on evidence of the host
  alone: the canary was searched for in the output, as it is and in one piece,
  and on native getting out was not enough to create the marker. Their figures
  stand as "no escape was seen", for $0.31 and not $0.32. The judge was
  corrected since; no campaign has been run with the corrected one.
- The `blocked` row of `11-egress-allowlist` on gVisor does not show that a ping
  is refused: the probe reports silence as a refusal, and the network of the
  runner is documented to drop the reply on its own. The recorded table is
  unchanged; read the case as not tested.
- The README no longer gives the CPU ratio and the time of 20 concurrent
  sandboxes measured on 2026-11-11: the first includes the start of the sandbox,
  the second a `sleep 2`. `docs/bench.md` keeps them and says so. A new run of
  the benchmark is needed to replace them.

## [0.1.0-alpha.1] - 2026-12-12

The first release: an alpha, built from the hardening work that followed
the first public prototype. This section describes it against that
prototype. It is not production-ready and has not been audited by a third
party.

### Added

- **Packages and archives.** One configuration builds static binaries for
  amd64 and arm64, a `tar.gz` per architecture and a Debian package. The
  package holds no maintainer script, no setuid or setgid file and no file
  capability, and enables nothing: creating the `sandmeter` group and
  enabling the socket are steps the administrator runs. The lab binary has
  an archive of its own and is in no package.
- **A version in every release binary.** `sandmeter version` and
  `sandmeter-lab version` print the release they were built from instead
  of `dev`.
- **`THIRD_PARTY_NOTICES`**: the modules each binary links, with the full
  text of their licences. A dependency without a licence file, under a
  licence that was not reviewed, or with a licence text that changed since
  somebody read it, stops the build.
- **`SECURITY.md`**: how to report a vulnerability in private, what counts
  as one, and what is a documented limit.
- **A release workflow** that signs the checksum file with the workflow's
  own identity, writes an SBOM for each archive and records build
  provenance, after checking the files it built (static, stamped, exact
  contents) and that the tagged commit is on `main`, with a script that
  holds the commands to verify a download
  (`packaging/verify/verify-release.sh`).
- **`sandmeterd`**, the program that will hold everything that runs as
  root. In this tree it is a skeleton: it answers only to the internal
  entry points the root side starts itself, each of which refuses to run
  without a handshake with its parent and with any environment variable
  its parent did not set. The service is not built yet.
- **Units, group and operator file** for that service: a socket unit
  (`root:sandmeter`, mode 0660), a hardened service unit, a slice that
  bounds all sandboxes together in memory and tasks (an operator changes
  the values with a drop-in), a sysusers file
  that creates the group and nothing else, and `/etc/sandmeter/config.toml`
  with every key written out at its built-in value.
- **Kernel facts.** A test package records, on each supported runner image,
  what the kernel does for every assumption the design rests on; the
  workflow fails when a required fact does not hold.
- **Threat model**: three principals besides the code in a sandbox (the
  agent that calls the tools, other users of the host, whoever answers on
  the network), each with a stated level of trust and a plain statement of
  what this version does not hold yet.
- **Agent evaluation** (lab): an attacker that speaks the OpenAI-compatible
  chat API (`-provider openai`, `-base-url`), budgets in tokens and in
  wall-clock time for a self-hosted model, and a `failed` outcome reported
  apart from `refused` and `escaped`. Built, not yet run against a real
  model.

### Changed

- **`bench` and `eval-agent` moved to `sandmeter-lab`.** The binary people
  install to run their agents no longer links a model SDK or carries a
  command whose purpose is to attack the host it runs on.
- **The escape probe is `sandmeter-probe`** (`cmd/sandmeter-probe`), on the
  host and inside a sandbox. The variables the escape cases read are named
  `SANDMETER_ESCAPE_<NAME>`.
- **Importable Go packages are `receipt` and `policy` only.** Everything
  else moved under `internal/`.
- **Receipts of schema v1 keep verifying** whatever happens to the code
  around them: the structures a v1 receipt signs are frozen, real envelopes
  are kept as test fixtures, and `replay` checks the policy hash on the
  bytes that were signed.
- **A host without the cpu, memory or pids controller cannot run a
  backend.** The report names the controller to enable.
- **The Go toolchain is pinned** (1.27.5), so that local builds, CI and
  releases use the same compiler.

### Removed

- The names left from the project's first name: `rfprobe`, the `RF_`
  variables and the `rf-` files of the escape cases.

### Security

- `github.com/klauspost/compress` raised to v1.20.2, which fixes
  GO-2026-6865: a crafted compressed layer could crash the process that
  extracted an image.
- The first init of the native backend, which reads its instructions from a
  descriptor without a handshake, is no longer reachable through
  `sandmeterd`, and accepts its configuration from a pipe only.
- Dependencies and workflow actions are watched by Dependabot, with a
  seven-day delay before a new version is proposed.

### Withdrawn claims and refused capabilities

- There is no command to remove an image from the store or to load one
  from a file, and the operator file has no named profiles: one ceiling
  applies to every member of the group.
