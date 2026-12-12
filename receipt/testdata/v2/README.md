# Test vectors of schema v2

These files are records of schema `sandmeter.receipt/v2` with everything a verifier needs to check itself
against them. `docs/receipt-format.md` is the specification and uses `stop.json` as its worked example;
`docs/schema/receipt-v2.schema.json` is the JSON Schema of the payloads.

They are written by a test, from records spelled out in `receipt/fixtures_test.go`, and compared with what the
same test builds on every run:

    go test ./receipt -run TestV2Vectors -update

No sandbox ran to make them: the values are made up to use every part of the schema. What is real is the
encoding, the DSSE envelope, the Ed25519 signatures and the chain.

Once schema v2 has been published in a release, these files stand for records that exist elsewhere. From then
on a test that fails on them has found a change to a published format, and the answer is a new schema version,
not new vectors.

## One record of each kind

| File | Content |
|---|---|
| `<kind>.json` | the DSSE envelope, as `receipt.SignRecord` writes it |
| `<kind>.payload.json` | the signed payload: the base64-decoded `payload` of that envelope, one line, no final newline |
| `<kind>.pae.hex` | the DSSE pre-authentication encoding of that payload in hexadecimal: the exact bytes the signature is over |
| `key.pub.pem` | the public key, PKIX, PEM |

In the order `command`, `snapshot`, `interrupted`, `restore`, `export`, `stop` the six records are one session,
with sequence numbers 1 to 6. As a chain it is complete, and it holds one interrupted command (number 3).

| Kind | In it |
|---|---|
| `command` | exit 0; three requests through the proxy (one allowed, one refused by name, one with an invalid target); six diff entries, among them a deletion, a symbolic link, a file with an extended attribute and a name that is not UTF-8; one counter that was not measured (`pids_max_hits` is null); one superseded path |
| `snapshot` | a snapshot taken on top of the image |
| `interrupted` | a command whose intent was written and whose end nobody recorded |
| `restore` | the writable layer reset to the snapshot |
| `export` | a complete change set |
| `stop` | the session stopped at the client's request |

## Two more sessions

`chain/` is a session of three records under the names the service gives the files of a session: a command
that the memory limit killed (a truncated diff, no content hash for one file), an export that was cut short,
and the stop. As a chain it is complete and has no interrupted command.

`chain-broken/` is the same session without its second record. As a chain it is broken at position 2: the
place of record 2 holds record 3.

## The key

The signing key is derived from a label in the test (`sha256("sandmeter receipt v2 test vector key")` is the
Ed25519 seed), so anyone can sign with it. It protects nothing and must never be trusted for anything but these
files. Its key identifier is `5141f88418cd6e03`.

## shape.txt

`shape.txt` is not a vector. It lists every struct of schema v2 with its members, types and JSON keys, and a
test compares the declarations with it.
