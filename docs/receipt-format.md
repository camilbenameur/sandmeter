# The receipt format

This page specifies the signed records that sandmeter writes, closely enough to verify one without sandmeter:
the envelope, the bytes that are signed, the keys, every member of every record, the chain that ties the records
of a session together, and what a valid signature does and does not prove.

**Status:** 0.1.0-alpha.1 writes and verifies schema v1 only. Schema v2 is specified here and nothing writes it
yet: `sandmeter verify` rejects a v2 record, the test vectors of this page included. To read a receipt this
release wrote, see [schema v1](#schema-v1).

Three things ship with it and are checked against each other by the tests of the `receipt` package:

- this page;
- the JSON Schemas in [`docs/schema`](schema): `receipt-v1.schema.json` and `receipt-v2.schema.json`
  (draft 2020-12);
- the test vectors in `receipt/testdata/v2` (schema v2) and the recordings in `receipt/testdata/v1` (schema v1),
  each with its payload, its public key and, for v2, the exact bytes that were signed.

There are two schema versions. Schema v1 (`sandmeter.receipt/v1`) is what the first builds wrote: one receipt
per command, no chain. It is frozen and keeps verifying. Schema v2 (`sandmeter.receipt/v2`) is described first
and in full; [schema v1](#schema-v1) has its own section at the end.

The format has not been reviewed by a third party.

## 1. The envelope

A record is stored and exchanged as one [DSSE](https://github.com/secure-systems-lab/dsse) envelope, a JSON
object:

<!-- members: Envelope -->
| Member | Type | Meaning |
|---|---|---|
| `payloadType` | string | Always `application/vnd.sandmeter.receipt+json`, in every schema version. The version is inside the payload. |
| `payload` | string | Base64 of the payload: the bytes that were signed. |
| `signatures` | list | One or more signatures. sandmeter writes one. |

<!-- members: Signature -->
| Member | Type | Meaning |
|---|---|---|
| `keyid` | string | A hint for finding the key: the [key identifier](#3-keys). It is not signed and may be absent or wrong. |
| `sig` | string | Base64 of the 64-byte Ed25519 signature. |

What sandmeter writes: the envelope as indented JSON, base64 in the standard alphabet with padding, one
signature with its `keyid`, and for a v2 record a final newline.

What a verifier accepts, as DSSE requires:

- base64 in the standard or the URL-safe alphabet, with or without padding. A text that mixes the two alphabets
  is refused;
- any number of signatures up to 64, of which **every one is tried**: the record verifies if at least one
  signature is valid for the key the verifier holds. `keyid` never decides whether a signature is tried;
- members of the envelope it does not know, which it ignores. The envelope is not signed, so nothing in it can
  change what the payload says. This tolerance stops at the envelope: the payload is read strictly. Names
  are compared exactly, case included: `Payload` is a member a verifier does not know.

A verifier refuses an envelope whose `payloadType` is anything else, an envelope larger than 64 MiB (before
decoding anything in it), and an envelope with more than 64 signatures. It also refuses an envelope that is not
JSON in UTF-8, in which a string or a name escapes half of a surrogate pair (in a member it ignores too), or in
which an object names a member twice: two verifiers could each read another payload.

## 2. The signed bytes

The signature is an Ed25519 signature (RFC 8032) over the DSSE pre-authentication encoding of the payload:

```
"DSSEv1" SP LEN(type) SP type SP LEN(payload) SP payload
```

`SP` is one space (0x20). `LEN` is a length in bytes, in decimal ASCII without leading zeros. `type` is the
payload type. `payload` is the payload exactly as transmitted: the bytes that the base64 text decodes to.
**A verifier never re-encodes anything to check a signature**: it decodes the base64 text, builds these bytes,
and checks the signature over them. Only then does it look inside the payload.

### Worked example

`receipt/testdata/v2/stop.json` is the last record of the example session. Its payload is these 458 bytes, on
one line, without a final newline (they are also in `stop.payload.json`):

```json
{"schema":"sandmeter.receipt/v2","kind":"stop","id":"00000000000000000000000000000006","chain":{"session":"00112233445566778899aabbccddeeff","seq":6,"prev_sha256":"4e4fed70042fd364a58c805a9be95bb172573697d1c7862172cb0ca8c02eb1d8"},"uid":1000,"time":"2026-11-18T09:38:00Z","host":{"kernel":"Linux 6.8.0-87-generic","arch":"amd64","sandmeter_version":"0.1.0","commit":"0123abc","backend":"native","backend_version":""},"stop":{"reason":"requested","error":""}}
```

The payload type is 38 bytes long, so the signed bytes are the 53 bytes

```
DSSEv1 38 application/vnd.sandmeter.receipt+json 458 
```

(ending with a space) followed by the 458 bytes of the payload: 511 bytes in all. `stop.pae.hex` holds them in
hexadecimal. The signature in `stop.json` is

```
71gxeJ3UnraSvnO740mH5UOtucO/cT2C1q6nOxc2v3QvVNMH2ZfVkzZ/1eZ1fb+E9F/77KkNKsFZsMEbz0/cAw==
```

and the key that made it is in `key.pub.pem`; its identifier is `5141f88418cd6e03`.

### Verifying it with standard tools

The commands below were run with OpenSSL 3.0.13 and jq 1.7 on the committed vectors, one at a time, and are
given exactly as they were run. `jq` only takes two strings out of the JSON envelope; everything that matters
is done by `openssl`. Run them in a scratch copy of `receipt/testdata/v2`, because they write files. `-rawin`
needs OpenSSL 3.0 or later.

```sh
jq -j .payload stop.json > payload.b64
jq -j '.signatures[0].sig' stop.json > sig.b64
openssl base64 -d -A -in payload.b64 -out payload.bin
openssl base64 -d -A -in sig.b64 -out sig.bin
cmp payload.bin stop.payload.json
printf 'DSSEv1 38 application/vnd.sandmeter.receipt+json 458 ' > pae.bin
cat payload.bin >> pae.bin
openssl pkeyutl -verify -pubin -inkey key.pub.pem -rawin -in pae.bin -sigfile sig.bin
```

The last command prints `Signature Verified Successfully`. 458 is the size of `payload.bin` in bytes
(`wc -c payload.bin`). To check the bytes you built against the vector:

```sh
xxd -p -c 0 pae.bin > pae.hex
cmp pae.hex stop.pae.hex
```

The key identifier and the link to the previous record are plain SHA-256 sums:

```sh
openssl pkey -pubin -in key.pub.pem -outform DER -out pub.der
tail -c 32 pub.der > pub.raw
openssl dgst -sha256 pub.raw
openssl dgst -sha256 export.payload.json
```

The first sum begins with `5141f88418cd6e03`, the key identifier. The second is
`4e4fed70042fd364a58c805a9be95bb172573697d1c7862172cb0ca8c02eb1d8`, which is the `prev_sha256` of the stop
record above: `export.json` is the record before it.

A signature that verifies is the first of three steps. The second is to read the payload under the rules of
its schema ([section 5](#5-schema-v2-the-payload)); the third, for a session, is to check the chain
([section 7](#7-the-chain)).

## 3. Keys

Signatures are Ed25519. A host has one signing key.

- **Public key file**: a PKIX `PUBLIC KEY` PEM block, the form `openssl`, `cosign` and most tools read. In a
  key directory it is `pub/<keyid>.pem`.
- **Key identifier**: the first 16 lower-case hexadecimal digits of the SHA-256 of the 32 raw bytes of the
  public key. It is the same in both schema versions.
- **Signing key file**: a PKCS#8 `PRIVATE KEY` PEM block, `receipt.key` in the key directory, mode 0600.
- **Forms of the first builds**, still read: a signing key as one line of standard base64 of the 32-byte seed,
  and a public key as one line of standard base64 of the 32 raw bytes.

Rules the `receipt` package enforces for keys on disk:

- A signing key is created on purpose, by one call, atomically (a temporary file, synced, then given its name
  with `link(2)`, which fails if the name is taken). Of several processes that create at the same moment, one
  wins and the others load its key.
- A signing key that is missing is an error. It is never a reason to create another one: when the signing key
  is gone and a public key is still there, nothing is created and the error names both files.
- A public key is never written over with another key. It is written again from the signing key when its file
  is missing.
- A signing key is loaded only if it is a regular file (never through a symbolic link), owned by the user who
  runs the program, and closed to group and others.

### Where the key came from

A signature says which key signed. Whether that is the right key depends on where the verifier got it, and the
package gives that a name, the *origin* of a key:

| Origin | Meaning |
|---|---|
| `pinned` | The key was in the verifier's own trust directory, put there by an earlier, deliberate step. |
| `explicit` | The person or job running the verifier named the key file. See the warning below: this is a statement about who chose the file, not about where it came from. |
| `unpinned` | Anything else: a key found beside the receipts, or fetched from the service being judged. |

A check that gates something ("the command exited 0", "no request was refused") must fail under an `unpinned`
key unless the caller explicitly allows it. A key that arrived with the records proves that the files were not
changed after someone signed them, and nothing about who that was: whoever wrote the records could have written
the key. An origin that was never stated counts as `unpinned`.

**`explicit` is only as good as the file it names.** A key file that was written by the tree or the job being
judged, or that is shipped in it (a CI step that writes its own key and its own receipts, and a gate that
verifies them with `--pub receipts/pub.pem`), is named explicitly by construction, and the gate then passes
under the key of the very job it judges. An explicit key counts only if its file does not come from the tree or
the job under judgement: a file in the verifier's own configuration, or one fetched from a place the judged job
cannot write. The command line that applies the gate should print where the key file is, so that a reader can
see which of the two it was; the package cannot tell.

A trust directory is a directory of `<label>.pem` files owned by the user and not writable by anyone else. A
label is given to a key only if the label is free; presenting another key under a label that is taken is the
error "the service key changed", and the file stays as it is until a person removes it.

## 4. Versions

The payload of an envelope is a JSON object whose first member, `schema`, names its schema version. A payload
is read by the rules of that version and by no others.

- **Within a schema version nothing is added.** No member is added, removed, renamed, moved or given another
  type, and no value is added to a list of allowed values. Any such change is a new schema version with a new
  schema string.
- **A verifier refuses a version it does not know**, by name, and reads nothing of such a payload. It does not
  read the members it recognises and skip the others: a reader that skipped an unknown member could skip the one
  that says "this list is incomplete".
- A build verifies every schema version that was ever published.

## 5. Schema v2: the payload

A session is a chain of records. Each record is one envelope whose payload is a JSON object with a common
header and exactly one block, the one its `kind` names.

### 5.1 The encoding

The payload of a v2 record has exactly one valid byte sequence for a given content. A writer must produce it;
sandmeter's verifier refuses a validly signed payload that is not in it.

- UTF-8, no byte order mark, no white space between tokens, no final newline.
- An object has exactly the members of its table below, in the order of the table, each once, spelled as shown.
  Every member is present. The only members that can be absent are the five blocks of the kinds a record is
  not.
- A string is written with these escapes and no others: `\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`; any
  other character below U+0020 as `\u00XX` with lower-case hexadecimal digits; `<`, `>` and `&` as `\u003c`,
  `\u003e` and `\u0026`; U+2028 and U+2029 as `\u2028` and `\u2029`. Every other character, `/` and
  U+007F included, is written as itself in UTF-8.
- An integer is written in decimal, with a leading `-` if negative, without leading zeros, fraction or
  exponent. Schema v2 has no other kind of number.
- A time is RFC 3339 in UTC with the suffix `Z`: `2026-11-18T09:38:00Z`. A fraction of a second is written only
  when it is not zero, with up to nine digits and no trailing zeros: `2026-11-18T09:30:02.5Z`.
- `true`, `false` and `null` are written in lower case. `null` appears only where a table says a member can be
  null. **A list is never null**: an empty list is `[]`.
- The `policy` member holds the bytes of the policy as they were signed, in the same encoding: no white space
  between tokens, the escapes above and no others, and no key twice in an object, at any depth. Its keys, their
  order and the spelling of its numbers are not part of this format. A writer that signs a policy it
  holds as other bytes (indented, or with `<` written raw, for instance) must put it in this form first and
  hash those bytes: the hash is of the bytes in the payload, and a signer that hashed the others finds its record
  refused with "the policy in the record hashes to X".

This is the output of Go's `encoding/json` for the structs in `receipt/v2types.go`. The strictness has a
purpose: with one encoding there is no payload that two verifiers read differently (a repeated key, a key in
another case, a `null` for a number are all refused), and a verifier can test for it by encoding what it
decoded and comparing bytes. That comparison does not settle `policy`: a verifier that keeps its bytes as they
arrived writes them back unchanged, so it checks them on their own, and refuses a key twice in an object and an
escape that is not in the list above. A verifier that does not re-encode must still refuse a member it does not
know, a member that is missing or repeated, and a `null` where the table has none.

### 5.2 Three values, never a zero that means "unknown"

A measurement that could not be taken is `null`. Where a list could be incomplete, a member next to it says so.
A verifier treats `null` as "not measured" and never as zero, and treats a list as complete only when the
record says it is.

In the tables, **Source** says where a value comes from, which is what decides how far to trust it even under
a valid signature:

- *service*: decided or generated by the root side;
- *kernel*: read back from the kernel by the root side;
- *policy*: taken from the policy in force;
- *client*: chosen by the client that asked for the command;
- *sandbox*: chosen by a program inside the sandbox. Such a value is data, never a statement of the service.

### 5.3 The header

<!-- members: RecordV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `schema` | string | service | `sandmeter.receipt/v2`. |
| `kind` | string | service | `command`, `snapshot`, `restore`, `export`, `stop` or `interrupted`. |
| `id` | string | service | 32 lower-case hexadecimal digits chosen at random for this record. |
| `chain` | object | service | The place of the record in its session. |
| `uid` | integer, 0 to 4294967295 | kernel | The user the session belongs to: the uid of the process at the other end of the service's socket, or 0 when root ran the command without the service. |
| `time` | time | service | The host clock when the record was built. It is the host's word and nothing checks it. |
| `host` | object | service | The machine and the software that wrote the record. |
| `command` | object | | Present only when `kind` is `command`. |
| `snapshot` | object | | Present only when `kind` is `snapshot`. |
| `restore` | object | | Present only when `kind` is `restore`. |
| `export` | object | | Present only when `kind` is `export`. |
| `stop` | object | | Present only when `kind` is `stop`. |
| `interrupted` | object | | Present only when `kind` is `interrupted`. |

The six kinds:

- `command`: a command ran, or was to run and the sandbox could not be set up. One is written for every command
  for which a sandbox was created, whatever failed afterwards.
- `snapshot`, `restore`: the writable layer was frozen, or reset.
- `export`: the changes of the project left the service as a change set, whose manifest hash the record carries.
- `stop`: the session ended in an orderly way.
- `interrupted`: a command was about to start and no record of its end exists, because the service died. See
  [section 6](#6-the-intent-and-the-interrupted-record).

<!-- members: ChainV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `session` | string | service | The session identifier: 32 lower-case hexadecimal digits. |
| `seq` | integer, 1 and up | service | The position of the record in the session. The first record has 1; each later record of any kind has one more. |
| `prev_sha256` | string | service | Lower-case hexadecimal SHA-256 of the payload bytes of record `seq`-1, exactly as they were signed. Empty when `seq` is 1, 64 digits otherwise. |

<!-- members: HostV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `kernel` | string | kernel | System name and release, such as `Linux 6.8.0-87-generic`. |
| `arch` | string | service | Architecture of the binaries, such as `amd64`. |
| `sandmeter_version` | string | service | Version of the root side. |
| `commit` | string | service | Commit the root side was built from. |
| `backend` | string | service | `native` or `gvisor`. |
| `backend_version` | string | service | Release of the external runtime a backend wraps; empty for the native backend. |

### 5.4 The `command` block

<!-- members: CommandV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `argv` | list of strings | client | The command, verbatim. |
| `env_names` | list of strings | client, policy | Names of the environment variables the command was given, sorted. Values passed through from the caller are never recorded; literal values set by the policy are, inside `policy` (see [what a receipt discloses](#what-a-receipt-discloses)). |
| `workdir` | string | client, policy | Working directory of the command inside the sandbox. |
| `policy` | object | policy | The policy in force, as the bytes of its resolved form. Not read by a verifier. |
| `policy_sha256` | string | service | SHA-256 of the bytes of `policy` as they stand in the payload: 64 lower-case hexadecimal digits. |
| `ceiling_sha256` | string | service | Identifies the operator ceiling the policy was checked against. 64 digits, or empty. |
| `image` | object | service | The root filesystem image. |
| `outcome` | object | service | How the command ended. |
| `wall_limit_ms` | integer or null | policy, client | Longest the command was allowed to run, in milliseconds, rounded up. Null when there was no limit. Never 0. |
| `started_at` | time | service | Host clock before the command. |
| `finished_at` | time | service | Host clock after the command. |
| `duration_ms` | integer | service | Duration in milliseconds, measured on a monotonic clock, apart from the two times. |
| `stdout` | object | service | The standard output stream. |
| `stderr` | object | service | The standard error stream. |
| `counters` | object | kernel | Resource counters. |
| `network` | object | service | What the command did on the network, as far as the host could see. |
| `enforcement` | object | service, kernel | What was in force around the command. |
| `storage` | object | service | The writable layer after the command. |
| `workspace` | object or null | service | The imported project the command saw. Null when the session has none. |
| `diff` | object | service | The change set of the writable layer. |
| `errors` | list of strings | service | What failed on the host while the command was torn down and the record built. Empty when nothing did. |

A verifier checks that `policy_sha256` is the SHA-256 of the bytes of `policy` exactly as they appear in the
payload. It never decodes the policy and encodes it again for this: the keys of a policy belong to the policy
format, which changes on its own schedule, and a record must keep verifying after it has.

<!-- members: ImageV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `requested_ref` | string | client | The reference the session was started with. |
| `digest` | string | service | Digest of the image manifest that was used. |
| `diff_ids` | list of strings | service | Digests of the uncompressed layers, bottom layer first. Empty when the service does not know them. |

<!-- members: OutcomeV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `status` | string | service | `exited`, `signalled`, `killed`, `exec-failed` or `setup-failed`. |
| `exit_code` | integer or null | kernel | Exit status of the command. |
| `signal` | integer or null | kernel | Number of the signal that ended the command. |
| `kill_reason` | string | service | Why the sandbox ended the command, or empty. |
| `error` | string | service | Why the command could not be started or the sandbox not set up, or empty. |

The status decides which of the other members hold a value. A verifier refuses any other combination:

| `status` | Meaning | `exit_code` | `signal` | `kill_reason` | `error` |
|---|---|---|---|---|---|
| `exited` | The command ran and ended by itself. | set | null | empty | empty |
| `signalled` | A signal the sandbox did not send ended it. | null | set | empty | empty |
| `killed` | The sandbox ended it. | null | set or null | one of the reasons below | empty |
| `exec-failed` | The sandbox was set up and the command could not be started in it. | 126 or 127 | null | empty | set |
| `setup-failed` | The sandbox could not be set up. No process of the command existed. | null | null | empty | set |

Kill reasons: `wall-timeout` (ran longer than its time limit), `oom` (the kernel killed the sandbox for its
memory limit), `cancelled` (the client cancelled or went away), `stopped` (the session was stopped while the
command ran), `disk-floor` (free space on the state filesystem fell under the operator's floor),
`supervisor-lost` (the process supervising the sandbox from the host went away and the sandbox ended itself),
`init-lost` (the first process of the sandbox ended without reporting how the command ended; what the command
did before is unknown).

<!-- members: StreamV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `sha256` | string | service | SHA-256 of every byte the command wrote to the stream, delivered or not. 64 digits, or empty. |
| `bytes` | integer | service | Number of bytes the command wrote to the stream. |
| `delivered` | integer | service | Number of those bytes handed to the client. Less than `bytes` when the client stopped reading; never more. |

<!-- members: CountersV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `scope` | string | service | Which processes the numbers cover besides the command: `workload` (none), `init+workload` (the sandbox's own first process too), `runtime+workload` (the external runtime too). |
| `memory_peak_bytes` | integer or null | kernel | Peak memory, in bytes. |
| `oom_kills` | integer or null | kernel | Number of kills by the kernel for the memory limit. |
| `cpu_usage_usec` | integer or null | kernel | Processor time used, in microseconds. |
| `pids_peak` | integer or null | kernel | Peak number of tasks. |
| `pids_max_hits` | integer or null | kernel | Number of forks the task limit refused. |
| `error` | string | service | Why counters are null when reading them failed. Empty when the kernel simply does not have them. |

Each counter is null when the kernel or the backend could not provide it.

<!-- members: NetworkV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `mode` | string | policy | Network mode of the policy: `none` or `proxy`. |
| `recorded` | boolean | service | False when nothing recorded requests (mode `none`: there is no proxy and nothing leaves the sandbox). `flows` is then empty and that emptiness is not evidence. |
| `complete` | boolean | service | True when every request the proxy received is in `flows`. |
| `incomplete` | string | service | Why the list is not complete. Empty when `complete` is true. |
| `flows` | list of objects | service | The requests the proxy received, allowed or not, in the order they arrived. |

`flows` is the proxy's own account. A program that does not use the proxy has no route out of the sandbox and
leaves no entry.

<!-- members: FlowV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `name` | string | sandbox | Host of the request, normalised: a lower-case DNS name or an IPv4 address. Empty when the target was not a valid destination. |
| `port` | integer, 0 to 65535 | sandbox | Port of the request. |
| `invalid_bytes` | integer | service | Length in bytes of a target that was not valid; 0 otherwise. |
| `invalid_sha256` | string | service | SHA-256 of a target that was not valid; empty otherwise. The target itself is not repeated. |
| `address` | string | service | The address that was dialled; empty when none was. |
| `verdict` | string | service | `allowed` or `denied`. |
| `reason` | string | service | Why a request was denied or failed; empty for an allowed request that completed. |
| `bytes_up` | integer | service | Bytes relayed from the sandbox. |
| `bytes_down` | integer | service | Bytes relayed to the sandbox. |

Flow reasons: `not-allowed` (name and port are not in the allow list; nothing was resolved or dialled),
`special-address` (the address about to be dialled is loopback, link-local, private, shared, reserved,
multicast, a metadata address, one of the host's own or one the operator denies), `sni-mismatch` (the TLS
handshake inside the tunnel named another server than the request), `not-tls` (the destination requires TLS and
the tunnel did not begin with a TLS handshake), `bad-request` (not a request the proxy serves, or not a valid
destination), `resolve-failed`, `dial-failed`, `limit` (a bound of the proxy was reached).

<!-- members: EnforcementV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `controls` | list of objects | service | Every control the policy required, with what the host probe found before the session started; then, as not enforced, the control behind every built-in default limit that was not applied because the backend cannot enforce it on this host. |
| `syscall_profile` | string | policy | System call profile of the policy. |
| `seccomp_sha256` | string | service | SHA-256 of the filter program that was installed; empty with profile `off`. |
| `observed` | object | kernel | What was read back from the kernel for this command. |

<!-- members: ControlV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `id` | string | service | Name of the control, such as `limits.memory` or `network.proxy`. |
| `enforced` | boolean | service | Whether the control was enforced. |
| `reason` | string | service | Why it is not enforced; empty when it is. |

A reader that needs a control looks for its `id` and requires `enforced` to be true. A limit that is null
because the policy asked for "unlimited" has no line: nothing was required and nothing was withheld.

<!-- members: ObservedV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `workload` | object | kernel | Posture of the process that became the command, read before it executed the command's program. |
| `init` | object | kernel | Posture of the first process of the sandbox. Every member of it is null or empty on a backend that has no such process on the host's kernel. |
| `uid_map` | string | kernel | Lines of `/proc/<pid>/uid_map` of the workload, fields separated by one space, lines by a newline. Empty when the workload is not a process of the host's kernel. |
| `gid_map` | string | kernel | The same for `gid_map`. |
| `settings` | list of objects | kernel | Kernel settings the backend wrote for the sandbox's user namespace, each read back. Sorted by name. A setting that is not listed was not read back: treat its absence as "not enforced". |
| `cpu_max` | string | kernel | The cgroup file `cpu.max` of the session, verbatim and trimmed. Empty when not read. |
| `memory_max` | string | kernel | `memory.max`, likewise. |
| `memory_swap_max` | string | kernel | `memory.swap.max`, likewise. |
| `pids_max` | string | kernel | `pids.max`, likewise. It includes what the backend reserves for its own processes inside the sandbox. |
| `mount_options` | string | kernel | Options of the root overlay as the kernel reports them in mountinfo. |
| `runtime` | list of objects | kernel | Host processes of the external runtime that ran the command. Empty for the native backend. |

Nothing in `observed` is what the service intended: a value appears only if the kernel reported it.

<!-- members: PostureV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `tasks` | integer or null | kernel | How many tasks of the process were read. Each member below holds a value only if all of them agreed on it. |
| `seccomp_mode` | integer or null | kernel | The `Seccomp` field of `/proc/<pid>/task/*/status`: 2 with a filter, 0 without. |
| `no_new_privs` | boolean or null | kernel | The `NoNewPrivs` field. |
| `cap_eff` | string | kernel | Effective capability set, as the hexadecimal mask of the same file. Empty when not read. |
| `cap_prm` | string | kernel | Permitted set. |
| `cap_inh` | string | kernel | Inheritable set. |
| `cap_bnd` | string | kernel | Bounding set. |
| `cap_amb` | string | kernel | Ambient set. |

<!-- members: SettingV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `name` | string | service | Name of the setting under `/proc/sys` with dots for slashes, such as `user.max_user_namespaces`. |
| `value` | string | kernel | What the kernel printed, trimmed. |

<!-- members: RuntimeProcessV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `role` | string | service | What the process is, in the runtime's own words: `sentry` or `gofer` for gVisor. |
| `uid` | integer, 0 to 4294967295 | kernel | Effective uid of the process on the host. 0 is the host's root. |
| `gid` | integer, 0 to 4294967295 | kernel | Effective gid of the process on the host. |

<!-- members: StorageV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `upper` | string | policy | Storage mode of the policy: `disk` or `tmpfs`. |
| `quota_bytes` | integer or null | policy | Hard quota of the layer, in bytes. Null with `disk`, where there is none. |
| `quota_inodes` | integer or null | policy | Hard quota of the layer, in inodes. Null with `disk`. |
| `used_bytes` | integer or null | kernel | What the layer holds, in bytes. Null when it could not be measured. |
| `used_inodes` | integer or null | kernel | What the layer holds, in inodes. Null when it could not be measured. |

<!-- members: WorkspaceV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `manifest_sha256` | string | service | Hash of the import manifest the service computed from what it extracted: the project exactly as this command saw it. 64 digits. |
| `entries` | integer | service | Number of entries of the import. |
| `bytes` | integer | service | Size of the import, in bytes. |
| `superseded` | list of objects | service | What the session had written at a path that then changed on the host, and that was dropped before this command so that the host's version is the one it saw. Sorted by `path` as the entries of a diff are, then by `layer`, strictly ascending: the same path of the same layer is listed once. At most 10,000 entries, and at most 4 MiB (4,194,304 bytes) once encoded, counting the list from its opening bracket to its closing one. |
| `superseded_total` | integer | service | Number of entries that were dropped, whatever the list holds. It is exact. |
| `superseded_truncated` | boolean | service | True exactly when the list holds fewer entries than `superseded_total`. Every entry was dropped all the same. |

<!-- members: SupersededV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `path` | string | sandbox | Path relative to the project. See [names](#57-names-chosen-in-a-sandbox). |
| `path_escaped` | boolean | service | True when `path` holds the quoted form of a name that is not valid UTF-8. |
| `type` | string | service | `file`, `dir`, `symlink`, `other`, or one of the two marks of the overlay: `whiteout` (a deletion) and `opaque` ("everything below is gone"). |
| `sha256` | string | service | SHA-256 of the content that was dropped, for a regular file that could be hashed; empty otherwise. |
| `layer` | string | service | Where the entry was: `upper` for the writable layer, or the identifier of a snapshot. |

### 5.5 The diff

<!-- members: DiffV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `base` | object | service | What the diff is relative to. |
| `status` | string | service | `complete` (every change is listed), `truncated` (a budget was reached) or `error` (the diff could not be computed). |
| `reasons` | list of strings | service | With `truncated`: the budgets that were reached, each at most once, in the order given below. Empty otherwise. |
| `error` | string | service | What failed, with `error`; empty otherwise. |
| `counts` | object | service | Changed paths by operation, including those a budget kept out of the list. |
| `budget` | object | service | The budget the diff was computed under. |
| `entries` | list of objects | sandbox | Each changed name once, sorted. |

The diff is **cumulative**: everything the session wrote since `base`, not only what the last command wrote.
`since_seq` on each entry tells the two apart.

Budgets, in their order: `entries` (more changed paths than the budget lists), `bytes` (the encoded list reached
its size budget), `depth` (a directory deeper than the budget was not entered), `path` (a path longer than the
budget was not entered), `hash-budget` (the bytes hashed reached their budget; later files are listed without a
content hash), `scan` (the number of directory entries read reached its bound: the walk stopped), `cancelled`
(the walk ran out of time).

With status `truncated` the entries are an arbitrary subset of the changes, not a prefix of the sorted order: the
walk lists the first entries it meets, and the kernel hands out the names of a directory in an order of its own. Two
walks of nearly the same tree may list different subsets. The counts are the only complete figure. Across truncated
walks, `since_seq` therefore means "since the last listing of the path", not "since the last change to it".

Entries are sorted: first the names that are valid UTF-8 (`path_escaped` false), in the order of the bytes of
`path`; then the names that are not, in the order of the bytes of their quoted form. A verifier refuses a list
that is not in strictly ascending order, which is also what guarantees that no name appears twice.

<!-- members: DiffBaseV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `kind` | string | service | `image` (relative to the image and the imported project) or `snapshot` (relative to a snapshot of the session). |
| `snapshot` | string | service | The snapshot identifier with `snapshot`; empty with `image`. |

<!-- members: DiffCountsV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `exact` | boolean | service | True when the whole writable layer was walked: the counts are then the true numbers, whatever the list holds. False when the walk stopped early (`scan`, `cancelled`, status `error`) or did not enter a directory (`depth`, or an entry of type `dir` with `skipped` set that is not a `delete`): the counts are lower bounds. |
| `added` | integer | service | Number of paths added. |
| `modified` | integer | service | Number of paths modified. |
| `deleted` | integer | service | Number of paths deleted. |
| `opaque` | integer | service | Number of directories whose earlier content was hidden as a whole. |

<!-- members: DiffBudgetV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `entries` | integer | service | Largest number of entries listed. |
| `bytes` | integer | service | Largest size of the encoded list, in bytes. |
| `depth` | integer | service | Deepest directory level walked. |

<!-- members: DiffEntryV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `path` | string | sandbox | Slash-separated path relative to the root of the sandbox filesystem. |
| `path_escaped` | boolean | service | True when `path` holds the quoted form of a name that is not valid UTF-8. |
| `target_escaped` | boolean | service | The same for `target`. |
| `op` | string | service | `add`, `modify`, `delete` or `opaque`. |
| `type` | string | service | `file`, `dir`, `symlink` or `other`. |
| `mode` | integer, 0 to 4294967295 | sandbox | Permission, setuid, setgid and sticky bits. |
| `uid` | integer, 0 to 4294967295 | sandbox | Owner as the sandbox sees it: 0 is its root. An owner outside the ids of the sandbox is 65534. |
| `gid` | integer, 0 to 4294967295 | sandbox | Group, likewise. |
| `nlink` | integer, 0 to 4294967295 | sandbox | Link count of an entry that is not a directory: above 1, the same content has other names. 0 for a directory and for a delete. |
| `xattrs` | list of strings | sandbox | Names of the extended attributes, without values and without the overlay's own marks. At most 64, sorted by their recorded text as bytes. |
| `xattrs_truncated` | boolean | service | True when there were more than the list holds. |
| `xattrs_escaped` | boolean | service | True exactly when at least one name of `xattrs` is recorded in its quoted form. |
| `size` | integer | sandbox | Apparent size of a regular file, in bytes. |
| `sha256` | string | service | SHA-256 of a regular file's content; empty otherwise. An entry without it that should have one carries `skipped`. |
| `target` | string | sandbox | A symlink target, verbatim. It is never resolved. |
| `since_seq` | integer, 0 and up | service | Sequence number of the record after which the path was first seen in this state: the changes of the command with sequence number n are the entries whose `since_seq` is n. |
| `skipped` | string | service | Empty for a normal entry. Otherwise why the entry is listed without its content. |

Skip reasons: `unreadable` (the file could not be opened or read), `too_large` (larger than the bound on one
hashed file), `hash_budget` (the budget of hashed bytes was spent before this file), `too_deep` (a directory
deeper than the budget; it was not entered and what it holds is not listed), `path_too_long` (a path longer than
the budget; a directory was not entered). A program in the sandbox cannot suppress the diff by making one entry
hard to read: the entry is listed without content instead.

### 5.6 The other blocks

<!-- members: SnapshotV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `snapshot` | string | service | Identifier of the snapshot that was taken. Not empty. |
| `parent` | object | service | What the snapshot was taken on top of: a diff base. |

<!-- members: RestoreV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `to` | object | service | The state the writable layer was reset to: a diff base. |

<!-- members: ExportV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `manifest_sha256` | string | service | Hash of the manifest of the change set that left the service. 64 digits. |
| `workspace_manifest_sha256` | string | service | The import manifest the changes are relative to. 64 digits. |
| `status` | string | service | `complete` (the manifest lists every path the session changed under the project directory) or `truncated`. |
| `reasons` | list of strings | service | With `truncated`: what cut the manifest short, from the budgets of a diff, in their order. Empty with `complete`. |
| `entries` | integer | service | Number of entries of the manifest. |
| `bytes` | integer | service | Sum of the sizes of the bodies that were sent, in bytes. |
| `skipped` | integer | service | Number of entries listed without a body. |
| `omitted` | integer | service | Number of changed paths known to exist that the manifest does not list at all. A lower bound when the walk stopped early; 0 with `complete`. |

An export record binds a change set to the chain: a client applies a change set only after checking its
manifest against `manifest_sha256`, under a key it has pinned. A change set is never complete by default.

<!-- members: StopV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `reason` | string | service | `requested` (the client asked), `client-gone` (its connection closed), `shutdown` (the service was told to stop), `service-lost` (the process that held the session died; a later start of the service wrote the record) or `error`. |
| `error` | string | service | The failure with `error`, and any failure to release what the session held; empty when there was none. |

<!-- members: InterruptedV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `argv` | list of strings | client | The command as it was about to be started. |
| `env_names` | list of strings | client, policy | Names of the environment variables it was to be given. |
| `workdir` | string | client, policy | Its working directory. |
| `policy_sha256` | string | service | Hash of the policy it was to run under. 64 digits, or empty. |
| `intent_time` | time | service | Host clock when the intent was written, before the command started. |

### 5.7 Names chosen in a sandbox

A file name on Linux is any bytes; JSON carries text. A name that is valid UTF-8 is recorded as itself, with
its `*_escaped` flag false. A name that is not is recorded in the form of Go's `strconv.Quote` (double quotes
around it, the bytes that are not UTF-8 as `\xNN`, quotes and backslashes escaped), with the flag true.

The text alone does not identify a name: a valid name can be spelled, character for character, like the quoted
form of another. **A name is the pair of text and flag.** A verifier refuses a text marked as escaped that is
not exactly the quoted form of a name that needed quoting, so a name has one recorded form and no two names
share one.

The names of extended attributes have one flag for the whole list, so the text itself says whether it is
quoted: a name that is not valid UTF-8, *or that begins with a double quote*, is recorded quoted. A recorded
name that begins with a double quote is therefore always a quoted one.

### 5.8 Rules beyond the schema file

The JSON Schema states the shape. A verifier also checks, and refuses a record that fails any of these:

- the payload is in the one [encoding](#51-the-encoding);
- exactly the block that `kind` names is present;
- `chain.seq` is at least 1, and `chain.prev_sha256` is empty exactly when it is 1;
- every time is in UTC and no list is null;
- `policy` is an object in that encoding, with no key twice in any object, and `policy_sha256` is the SHA-256 of
  its bytes;
- the [outcome table](#54-the-command-block) holds; `wall_limit_ms` is positive or null; no stream delivered more
  bytes than were written;
- `flows` is empty when `recorded` is false; `incomplete` is empty when `complete` is true;
- `superseded_total` is at least the length of `superseded`, and `superseded_truncated` is true exactly when it
  is greater; `superseded` has at most 10,000 entries and is at most 4 MiB once encoded; it is sorted by `path`
  (unescaped names first, then escaped ones, each compared as bytes), then by `layer` compared as bytes, and
  strictly ascending: an entry that sorts before its predecessor, or equal to it, is refused;
- a diff or export names budgets exactly when its status is `truncated`, each once and in order; a diff has an
  `error` exactly when its status is `error`; `counts.exact` is false when the walk stopped early or did not enter a
  directory, as [its row](#55-the-diff) says; a complete export has `omitted` 0;
- a diff base names a snapshot exactly when its kind is `snapshot`;
- diff entries are in strictly ascending order; attribute names are in strictly ascending order;
- every escaped name is in its one form, and `xattrs_escaped` matches the list;
- every member that holds a SHA-256 is 64 lower-case hexadecimal digits (or empty where the tables allow it);
- every member with a list of allowed values holds one of them.

A verifier also bounds the *shape* of a payload before it builds anything from it, so that what it spends
depends on the size of the payload and not on what the payload claims (three bytes, `{}`, can stand for a
structure of hundreds). sandmeter's verifier refuses a payload, of either schema, with lists or objects nested
more than 32 deep, with a list or object of more than 200,000 elements, or with more than 4,000,000 elements and
members in all. These limits are far above what a record the service writes comes to, and a verifier written
from this page may use the same figures.

A payload that sandmeter's verifier accepts validates against `receipt-v2.schema.json`. The converse does not
hold: the schema cannot state the rules above.

## 6. The intent and the interrupted record

Before the service lets a command start, it writes an *intent* to its own disk and syncs it: the place the
command's record will take in the chain, the time, the argv, the names of the environment variables, the
working directory and the policy hash. If the intent cannot be written, the command does not start.

If the service then dies before it records how the command ended, the next start of the service finds the
intent without a record and writes an `interrupted` record from it, with the sequence number the command would
have had. A command therefore cannot run and leave no trace by taking the service down. An `interrupted` record
says that the command was about to start; **whether it ran, and what it did, is not known.**

The intent is not signed and never leaves the service. It is specified here because the same package defines
it, and it is encoded under the same rules as a record, followed by one newline:

<!-- members: IntentV2 -->
| Member | Type | Source | Meaning |
|---|---|---|---|
| `schema` | string | service | `sandmeter.intent/v2`. |
| `chain` | object | service | The place the command's record will take. |
| `time` | time | service | Host clock when the intent was written. |
| `argv` | list of strings | client | The command. |
| `env_names` | list of strings | client, policy | Names of the environment variables. |
| `workdir` | string | client, policy | Working directory. |
| `policy_sha256` | string | service | Hash of the policy in force. |

## 7. The chain

The records of one session form a chain, verified with one public key. Given the records in order, a verifier
checks for each position n, starting at 1:

1. the record verifies by itself (sections 1, 2 and 5);
2. its `chain.seq` is n;
3. its `chain.session` is the session of the first record;
4. its `chain.prev_sha256` is the SHA-256 of the **payload bytes** of record n-1, as they were signed (empty for
   n = 1);
5. no record follows a record of kind `stop`.

The order is part of what is checked: a verifier that is handed files takes them in the order of their names
and does not sort them by the sequence numbers they claim.

The result is one of three:

| Result | Meaning |
|---|---|
| `complete` | Every check holds and the last record is a `stop`. |
| `open` | Every check holds and the last record is not a `stop`. **Records may be missing after it.** |
| `broken` | A check failed: a record is missing, repeated, out of place, linked to another record than the one before it, of another session, of schema v1, or not signed by the key. The result names the first position that is wrong and why. |

A result also lists every `interrupted` record with its argv. A chain can be `complete` and still hold a
command whose end nobody recorded; a gate treats that as its own case and does not pass it as clean.

A chain proves nothing about what came after its last record. Deleting records from the end of a session leaves
a valid, shorter chain: `open` instead of `complete` if the `stop` record is among them, and indistinguishable
if a whole later session is removed. The SHA-256 of the last payload (the *head* of the chain) commits to every
record before it; publishing that one value somewhere the host cannot rewrite is what makes a later truncation
visible.

The example session in `receipt/testdata/v2` is, in this order, `command.json`, `snapshot.json`,
`interrupted.json`, `restore.json`, `export.json`, `stop.json`: a complete chain with one interrupted command.
`receipt/testdata/v2/chain` is a second session of three records, complete and clean, and
`receipt/testdata/v2/chain-broken` is the same session without its second record: broken at position 2.

## 8. What a signature proves, and what it does not

A valid signature under a key you trust proves that **the holder of that key signed exactly these bytes**, and
so that nobody changed them since.

It does not prove:

1. **That the host was honest.** The records are the host's own account. Whoever controls the host, or its
   signing key, can sign anything. There is no attestation of the host or of the backend.
2. **That the list of network flows is complete.** It is the proxy's list of the requests it received. `complete`
   is the proxy's statement about its own log.
3. **That read-only layers were not altered.** The diff covers the writable layer. It does not show a change
   made to an image layer or to the imported project by another route.
4. **That the times are right.** They are readings of the host clock, which nothing checks.
5. **That the tail of a chain is present.** See [section 7](#7-the-chain).
6. **Anything a client reported.** Records state what the root side observed. Nothing a client says about
   itself (that it applied a change set, for instance) is ever signed.

And a signature under a key that came with the records proves less still: see
[where the key came from](#where-the-key-came-from).

### What a receipt discloses

A signature does not hide anything: a receipt is plain text, and a signed record cannot be edited or deleted
from a chain without breaking it. **Treat receipts as confidential, and do not publish one without reading it.**

- `argv` and `workdir` are recorded verbatim, as the client gave them. A token passed as an argument is in the
  receipt.
- `policy` is recorded verbatim, and it holds the **literal values** of the environment the policy sets
  (`process.env`), not only their names. A secret written there is in every record of the session.
- `env_names` holds names only: the *values* of the variables a policy passes through from the caller
  (`env_pass`) are never recorded.
- File names and symbolic link targets in the diff, and the names of extended attributes, are recorded as the
  sandbox chose them, and so are the paths of `superseded`.
- Network requests are recorded with the destination the program asked for.

Put no secret in an argument or in a literal `process.env` value of a policy that will be run under a receipt;
pass it through `env_pass`, where only its name is recorded.

## Schema v1

Schema v1 is what the first builds wrote: one receipt per command, with no session, no sequence number and no
link to other receipts. It is frozen: the structs are in `receipt/v1.go`, recorded receipts are in
`receipt/testdata/v1`, and the tests of the package pin every name, type, key and position.

The envelope, the signed bytes and the key identifier are those of sections 1 to 3. The payload is read
strictly by its own structs: a member v1 does not have, data after the receipt, or another schema string is an
error. Schema v1 is not held to the one encoding of section 5.1.

A verifier checks that `policy_sha256` is the SHA-256 of the bytes of `policy` as they stand in the payload,
and reads nothing else of the policy to verify a receipt.

**A v1 receipt cannot say "not measured".** Its counters are plain integers, and a 0 can mean zero or unknown.
Its diff has one `truncated` flag for every way of being incomplete. Read a v1 receipt with that in mind.

**The diff of a v1 receipt is cumulative.** It lists what the writable layer holds when the command has ended:
everything written since the session started, or since its last snapshot or restore, not only what the command
of the receipt wrote. The receipt does not record which earlier commands there were. `sandmeter replay` runs
the command from the bare image, so its diff can be expected to match only for a command that itself ran from
the bare image, such as the only command of a session.

<!-- members: ReceiptV1 -->
| Member | Type | Meaning |
|---|---|---|
| `schema` | string | `sandmeter.receipt/v1`. |
| `id` | string | 32 hexadecimal digits chosen at random for this receipt. |
| `backend` | string | `native` or `gvisor`. |
| `capabilities` | object | What the backend said it enforced on the host. |
| `policy_sha256` | string | Hexadecimal SHA-256 of the bytes of `policy` as signed. |
| `policy` | object | The policy the command ran under. |
| `image` | object | The image the run started from. |
| `argv` | list of strings | The command, verbatim. sandmeter now refuses an argument that is not valid UTF-8; builds before that, 0.1.0-alpha.1 among them, ran and signed U+FFFD in the place of its bad bytes. The arguments of an MCP call are decoded before sandmeter sees them: there, such a byte is already U+FFFD, and is run and signed as that. |
| `exit_code` | integer | Exit status of the command. |
| `killed` | string | Empty unless the sandbox killed the command; then the reason, such as `wall-timeout`, `oom` or `cancelled`. |
| `started_at` | time | Host clock before the command. |
| `finished_at` | time | Host clock after the command. |
| `duration_ms` | integer | Duration in milliseconds, measured separately. |
| `stdout_sha256` | string | SHA-256 of the standard output that was kept. |
| `stderr_sha256` | string | SHA-256 of the standard error that was kept. |
| `stdout_truncated` | boolean | True when output went over the capture limit: the sum covers only the part before it. |
| `stderr_truncated` | boolean | The same for standard error. |
| `diff` | object | The change set of the writable layer. |
| `connections` | list of objects | The outbound flows the host firewall recorded, allowed or not. Best effort: see below. |
| `cgroup` | object | Counters read after the command ended. |
| `host` | object | The machine that ran the sandbox. |

<!-- members: CapabilitiesV1 -->
| Member | Type | Meaning |
|---|---|---|
| `backend` | string | Backend name. |
| `isolation` | string | The mechanism, such as `linux-namespaces`. |
| `cpu_limit` | boolean | The backend said it enforced the processor limit. |
| `memory_limit` | boolean | The memory limit. |
| `pids_limit` | boolean | The task limit. |
| `wall_timeout` | boolean | The time limit. |
| `networks` | list of strings | Network modes the backend could set up: `none` and `allowlist`. |
| `read_only_root` | boolean | A read-only root filesystem. |
| `seccomp` | boolean | A system call filter. |
| `drop_capabilities` | boolean | Dropped capabilities. |
| `snapshot` | boolean | Snapshots. |
| `needs_root` | boolean | The backend had to run as root on the host. |
| `notes` | list of strings | Host-specific caveats. Absent when there are none. |

<!-- members: ImageRefV1 -->
| Member | Type | Meaning |
|---|---|---|
| `ref` | string | The image reference. |
| `digest` | string | The image digest. |

<!-- members: DiffV1 -->
| Member | Type | Meaning |
|---|---|---|
| `sha256` | string | SHA-256 of the JSON encoding of `entries`, an empty list being `[]`. |
| `truncated` | boolean | True when the list is incomplete or holds entries without a content hash: the entry limit, the bound of 32 MiB on the encoded entries, the bound of 1,000,000 names examined or a hashing budget was reached, a directory past the depth, path or open file bound was not entered, a file or a directory could not be opened because no descriptor was left, the walk was cancelled, or it took more than 30 seconds after a command that was itself cancelled. |
| `entries` | list of objects | The changed paths. |

A directory that the image or a snapshot already had is listed, as `modify`, when its mode or its owner changed.
An entry has no owner: after a `chown` alone, the entry shows the mode the directory had all along. A change of
the root directory `/` itself is not recorded, nor is one of the extended attributes or the access control list
of a directory.

<!-- members: EntryV1 -->
| Member | Type | Meaning |
|---|---|---|
| `path` | string | Slash-separated path relative to the root of the sandbox filesystem. |
| `op` | string | `add`, `modify`, `delete` or `opaque`. |
| `type` | string | `file`, `dir`, `symlink` or `other`. |
| `mode` | integer | Permission, setuid, setgid and sticky bits. |
| `size` | integer | Size in bytes. |
| `sha256` | string | SHA-256 of a regular file's content; empty otherwise. |
| `target` | string | A symlink target, verbatim. |
| `path_escaped` | boolean | True when `path` holds the quoted form of a name that was not valid UTF-8. Absent when false. |
| `target_escaped` | boolean | The same for `target`. Absent when false. |
| `skipped` | string | `unreadable` or `too_large` when the entry was recorded without content; `too_large` also marks a directory that was not entered, because it is deeper than 128 levels, its path is longer than 4,096 bytes, or the diff held as many directories open as it may, or the diffs computed at the same time held, between them, as many as the limit on open files of the process leaves them. Absent otherwise. |

<!-- members: ConnectionV1 -->
| Member | Type | Meaning |
|---|---|---|
| `proto` | string | `tcp`, `udp`, `icmp` or the protocol number. |
| `dst_ip` | string | Destination address. |
| `dst_port` | integer | Destination port. Absent for protocols without ports. |
| `allowed` | boolean | Whether the firewall let the flow through. |

`connections` is not a complete record, and schema v1 has no member that says when it is not. The firewall
keeps allowed flows, refused TCP and UDP flows and refused flows of other protocols in three sets of 4,096
entries each, and a flow that finds its set full is not recorded. A program in the sandbox can fill a set and
then try destinations that will be missing from the list. They are refused all the same.

<!-- members: CgroupStatsV1 -->
| Member | Type | Meaning |
|---|---|---|
| `memory_peak_bytes` | integer | Peak memory, in bytes. |
| `oom_kills` | integer | Kills by the kernel for the memory limit. |
| `cpu_usage_usec` | integer | Processor time, in microseconds. |
| `pids_peak` | integer | Peak number of tasks. |
| `pids_max_hits` | integer | Forks refused by the task limit. |

<!-- members: HostV1 -->
| Member | Type | Meaning |
|---|---|---|
| `kernel` | string | System name and release. |
| `arch` | string | Architecture of the host binary. |
| `sandmeter_version` | string | Version of sandmeter. |
| `backend_version` | string | Version of the external runtime a backend wraps; empty for the native backend. |

The policy of a v1 receipt, as the builds that wrote v1 wrote it. A verifier does not need it:

<!-- members: PolicyV1 -->
| Member | Type | Meaning |
|---|---|---|
| `limits` | object | Resource limits. |
| `network` | object | Network part. |
| `filesystem` | object | Filesystem part. |
| `syscalls` | object | System call part. |

<!-- members: PolicyLimitsV1 -->
| Member | Type | Meaning |
|---|---|---|
| `cpu` | number | A number of cores. Absent when no limit was asked for. |
| `memory` | string | A size such as `512MiB`. Absent when no limit was asked for. |
| `pids` | integer | A number of tasks. Absent when no limit was asked for. |
| `wall` | string | A duration such as `60s`. Absent when no limit was asked for. |

<!-- members: PolicyNetworkV1 -->
| Member | Type | Meaning |
|---|---|---|
| `mode` | string | `none` or `allowlist`. |
| `allow` | list of strings | `host:port` destinations for mode `allowlist`. Absent when empty. |

<!-- members: PolicyFilesystemV1 -->
| Member | Type | Meaning |
|---|---|---|
| `read_only_root` | boolean | Whether the root filesystem was read-only. |

<!-- members: PolicySyscallsV1 -->
| Member | Type | Meaning |
|---|---|---|
| `filter` | string | `default` (a deny list) or `off`. |
