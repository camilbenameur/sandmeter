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

Do not open a public issue, a discussion or a pull request for a
vulnerability, and do not include one in a bug report about something else.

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
- **The preview backend.** The gVisor backend is a preview and is off
  unless the operator enables it. Nothing is guaranteed about it.
- **Denial of service inside the documented limits.** A sandbox that uses
  the processor time, memory, tasks, disk space or wall-clock time its
  policy and the operator's budgets allow is working as configured.

## Verifying a download

`packaging/verify/verify-release.sh` holds the commands that check a
release: the checksums, the signature of the checksum file, and the build
provenance. Do not install a file that fails one of them, and report it
through the channel above: either the download was damaged, or the file
did not come from this repository's release workflow.
