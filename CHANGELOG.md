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

- Nothing yet.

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

### Removed

- Nothing yet.

### Security

- Nothing yet.

### Withdrawn claims and refused capabilities

- Nothing yet.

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
  (`packaging/verify/verify-release.sh`). Built, not yet run: no release
  exists.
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
  backend.** The report names the controller to enable. Before, such a host
  ran sessions without that limit.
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
