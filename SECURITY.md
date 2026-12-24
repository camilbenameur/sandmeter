# Security policy

sandmeter runs code that is not trusted, and part of it runs as root. A
flaw in it matters. This page says how to report one, what counts as one,
and what is a documented limit instead.

sandmeter has not been audited by a third party. What it is meant to stop,
what it does not stop, and what its own privilege is are written in the
[threat model](docs/threat-model.md); the escape suite measures the first
of these on your own host.

## Reporting a vulnerability

Use the private vulnerability reporting of this repository: on its page,
open the **Security** tab and choose **Report a vulnerability**. The report
is visible only to the maintainers and to you.

If the **Report a vulnerability** button is not there, private reporting is
switched off for the repository and the maintainers have not noticed. Open
a public issue that says only "I have a security report and need a private
way to send it", with no detail of the flaw, no version and no code. A
maintainer answers there with a private channel, and the issue is deleted
once you have it.

Apart from that one request, do not open a public issue, a discussion or a
pull request for a vulnerability, and do not include one in a bug report
about something else.

A useful report has:

- the version (`sandmeter version`) or the commit;
- the host: distribution, kernel release, architecture, the backend used;
- the policy file and, for a service installation, the operator file;
- what you did, what happened, and what the documents say should have
  happened;
- the receipt of the run, if one was written.

You get a first answer within 14 days. It says whether the report is taken
as a vulnerability, and if it is, what happens next. There is no bounty.
You are credited in the changelog and in the advisory unless you ask not to
be.

## Supported versions

Fixes are made on the latest `0.y` release. Before the first release, they
are made on the `main` branch. Older releases get no fix: upgrade.

## What is a vulnerability

The service is not built yet, and 0.1.0-alpha.1 reads no operator file,
`/etc/sandmeter/config.toml` included. What this page says about the
operator's ceiling and budgets, `apply` and the `sandmeter` group applies to
the service. In this release, the commands that start a sandbox need root, and
their caller chooses the backend and the policy.

In a configuration that the documents list as guaranteed, each of these is
one:

- code in a sandbox reaches a file, a process, a device or a network
  destination outside what its policy allows;
- a policy is accepted that asks for more than the operator's ceiling
  grants;
- a receipt verifies and states something false about the command it
  describes;
- `apply` writes outside the change set that was reviewed;
- a user who is not a member of the `sandmeter` group uses the service;
- the root side handles hostile input (a project, an image, a policy, a
  request, what a sandbox wrote) in a way that corrupts memory, or is
  confused about a path: it reads, writes, removes or mounts something
  other than what it checked.

If you are not sure whether something is on this list, report it privately
anyway.

## What is a documented limit, not a vulnerability

These are stated in the documents. A report about one is still welcome,
through the same private channel if you think it is sensitive, and it may
change what the documents say; it is not handled as a vulnerability of
sandmeter.

- **A kernel vulnerability reachable through permitted system calls on the
  native backend.** The native backend shares the kernel of the host. The
  syscall filter narrows what a sandbox can call; it cannot make the kernel
  behind the remaining calls correct.
- **What membership of the `sandmeter` group grants.** A member can run
  commands in sandboxes within the operator's ceiling and use the budgets
  of the operator file. That is the purpose of the group, and the group is
  a privilege to give with care.
- **The preview backend.** The gVisor backend is a preview. The service will
  keep it off unless the operator enables it; `sandmeter run` and `sandmeter
  mcp` of this release run as root, read no operator file and run it for any
  caller that names it. Nothing is guaranteed about it.
- **Denial of service inside the documented limits.** A sandbox that uses
  the processor time, memory, tasks, disk space or wall-clock time its
  policy and the operator's budgets allow is working as configured.

## Verifying a download

`packaging/verify/verify-release.sh` holds the commands that check a
release: the checksums, the signature of the checksum file, and the build
provenance. Do not install a file that fails one of them, and report it
through the channel above: either the download was damaged, or the file
did not come from this repository's release workflow.

A pass proves that the release workflow of this repository made the files,
for the version tag the file names carry. It is only as good as the control
of who can create a version tag in the repository, which is a repository
setting and not something a download can show.
