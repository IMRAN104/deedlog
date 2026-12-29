# DeedLog

A tamper-evident, append-only audit log for legal documents, built on the Certificate Transparency Merkle tree (RFC 6962).

**Live demo:** [wake page](https://fcho4mcew4r6qzguudpxykah3e0orhjn.lambda-url.ap-southeast-2.on.aws/) then https://deedlog.demos.imranemon.xyz/

The demo server sleeps when idle to save cost, so press the wake button first and give it a minute.

[![CI](https://github.com/IMRAN104/deedlog/actions/workflows/ci.yml/badge.svg)](https://github.com/IMRAN104/deedlog/actions/workflows/ci.yml)
![.NET 10](https://img.shields.io/badge/.NET-10.0-512BD4)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

DeedLog stores document hashes and a little metadata, never the documents. Each submission gets a
receipt. With that receipt and the log's public key, anyone can check offline that a document
version is included in a tree head the log signed, along with the time the log put on that head.
A client that saves a tree head can later check that each newer head only adds entries after it.
Neither check depends on trusting the operator's database.

Longer write-ups are in [docs/](docs/README.md): [architecture](docs/architecture.md),
[design decisions](docs/decisions.md), [limitations](docs/limitations.md) and an
[interview guide](docs/interview-guide.md).

## The problem

At VettifyNG we produced verification reports that lawyers relied on. If a client disputed a
report six months later, how would we prove we had not changed it?

We had audit tables, like everyone. But an audit table can be edited by whoever can edit the data,
and the `updated_at` column changes along with it. "Trust our database" is not much of an answer
when the database is the thing in dispute. DeedLog is the tool I wanted then.

The wider version of this problem is land. In Bangladesh, forged and back-dated land deeds are a
long running source of disputes, and they work because records can be changed quietly after the
fact. A log like this does not stop anyone writing a false deed, and the operator still chooses
the time it signs. What it adds is a signed tree head for every entry. Once a client has saved a
head, the operator cannot remove, swap or insert entries in the part of the log that head covers
without its later heads failing a consistency check against the saved one. Someone still has to
run that check, and gossip between clients is not built yet (see Limitations).

## How it works

```mermaid
sequenceDiagram
    participant S as Submitter
    participant A as DeedLog API
    participant W as Append worker
    participant DB as SQLite (leaves)
    participant C as Client / auditor

    S->>A: POST /entries {documentHash, metadata}
    A->>W: queue on a channel
    W->>DB: insert batch, gap-free indices
    W->>W: append to Merkle tree, sign tree head (Ed25519)
    W-->>A: complete queued submission with receipt
    A-->>S: receipt: entry, leaf index, inclusion proof, signed tree head
    S->>S: deedlog verify receipt.json (offline)
    C->>A: GET /sth, GET /proof/consistency?from=old&to=new
    C->>C: accept the new head only if it extends the old one
```

1. A submitter hashes the document locally (SHA-256) and posts the hash plus a few metadata strings.
   The document never leaves their machine.
2. The request goes onto a bounded `System.Threading.Channels` queue (10,000 entries; when it is
   full, submitters wait instead of getting an error). A single writer drains up to 256 queued
   entries per batch, gives each entry the next leaf index, stamps one UTC timestamp for the batch,
   and writes the batch to SQLite in one transaction.
3. The writer appends the leaf hashes to an in-memory RFC 6962 Merkle tree and signs a tree head:
   tree size, root hash and timestamp, signed with the log's Ed25519 key.
4. Each submitter gets a receipt: the entry, its leaf index, the inclusion proof (O(log n) hashes)
   and the signed tree head. `deedlog verify` rebuilds the leaf from the entry, walks the proof up
   to the root and checks the signature. No network needed.
5. A client that has seen a tree head keeps it. Later it fetches the new head and a consistency
   proof and accepts the new head only if it is provably the old tree with leaves added at the end.
   If anyone edits, removes or reorders an old leaf, that proof cannot be produced.

### Hashing

Leaf hash is `SHA256(0x00 || leaf data)`, interior node hash is `SHA256(0x01 || left || right)`.
The prefixes keep leaves and interior nodes in separate domains. Without them, the 64 bytes of two
child hashes are also a valid leaf, so someone could present an interior node as if it were a logged
entry and produce a working inclusion proof for it (a second preimage attack on the tree).

Leaf data is a fixed binary layout: a version byte (`0x00`), an 8-byte big-endian `Int64` Unix
timestamp in milliseconds, the 32-byte raw document hash, a 2-byte big-endian `UInt16` metadata
pair count, and the metadata pairs sorted by .NET `StringComparer.Ordinal` (UTF-16 code units). Each
pair is UTF-8 encoded as a 2-byte big-endian `UInt16` key byte length, the key bytes, a 4-byte
big-endian `UInt32` value byte length, and the value bytes. Sorting means the same metadata always
hashes the same way whatever order the JSON arrived in. The receipt carries the entry, so the
verifier rebuilds these bytes itself rather than trusting a leaf hash it was handed.

## Quickstart

Needs the .NET 10 SDK (newer SDKs work too). The demo and load scripts also use `curl` (7.66+ for
`load.sh` `--parallel`), `jq` and `sqlite3`, and the load script uses `perl` for timing.

```bash
git clone https://github.com/IMRAN104/deedlog.git
cd deedlog
dotnet build
dotnet test

# start the log (data goes in src/DeedLog.Api/data/, the signing key is created on first start)
dotnet run --project src/DeedLog.Api -- --urls http://127.0.0.1:5080
```

In another terminal:

```bash
echo "Share purchase agreement, final" > contract.pdf
H=$(dotnet run --project src/DeedLog.Cli -- hash contract.pdf)

curl -s -X POST http://127.0.0.1:5080/entries -H 'content-type: application/json' \
  -d "{\"documentHash\":\"$H\",\"metadata\":{\"kind\":\"contract\",\"matter\":\"M-104\"}}" > receipt.json
curl -s http://127.0.0.1:5080/public-key > log.pub

dotnet run --project src/DeedLog.Cli -- verify receipt.json --key log.pub --document contract.pdf
# OK: contract.pdf matches the receipt; leaf 0 is in the signed tree of size 1 (root 9cb056857a79d3c8..., signed 2026-12-11 14:11:24 UTC)
```

Then open http://127.0.0.1:5080/ for the status page (see below).

Or with Docker, API only, no other services:

```bash
docker compose up --build    # listens on localhost:5080, data in the deedlog-data volume
```

The compose file and image have not been run by me in the environment these docs were last checked
in, because it has no Docker daemon. CI builds the image with `docker build .` but does not start a
container from it.

### Status page

`GET /` serves a single page that explains the log and shows it working:

- The latest signed tree head (entry count, signing time in UTC, root hash, signature) and the
  public key, each with a copy button, fetched from `/sth` and `/public-key`. The page shows that it
  is connected, not that the signature is valid; checking the signature is the CLI's job.
- A file picker that computes the SHA-256 fingerprint in the browser with Web Crypto (up to 50 MiB).
  The file never leaves the browser.
- An optional step that posts only `{"documentHash": ..., "metadata": {"label": ...}}` to
  `/entries`, after a warning that the entry is public and permanent and a consent checkbox. The
  receipt can be downloaded as `receipt.json` and checked with `deedlog verify`.
- A short explanation with an example tree, a glossary and what a receipt does not prove.
- English and Bengali, and light and dark themes. Only `ie.theme` and `ie.lang` are kept in
  `localStorage`.

The page is one HTML file (`src/DeedLog.Api/Pages/index.html`) compiled into the API assembly, with
inline CSS and JavaScript and no external fonts, scripts or images. It is served with a
Content-Security-Policy (`default-src 'none'`, `connect-src 'self'`, `frame-ancestors 'none'`, and
inline script and style allowed), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`
and `Cache-Control: no-cache`. These headers apply to `/` only; the API routes are unchanged.

A reply of 5xx to the page's `POST /entries` is never treated as a rejection, because a gateway
timeout or a crash after the write can follow a stored entry. The page unticks consent, warns that
resubmitting may create a duplicate and does not retry. It also blocks a second submission until the
current receipt has been downloaded or copied, and asks before the tab is closed while it has not.

The automated tests check the page's headers and static content only, not its behavior. These
browser checks were run by hand in headless Chromium (Playwright's `chrome-headless-shell`) against
a local API, with `/entries`, `/sth` and `/public-key` replies stubbed where noted:

- a stubbed 502 and 503 on `POST /entries` untick consent, disable submit and show the duplicate
  warning
- a real submission with a label shows the receipt JSON exactly as the server sent it, and a second
  submission stays blocked until the receipt is copied
- a stubbed receipt whose `metadata.label` differs from the one sent takes the unconfirmed path
- in Bengali, the CLI command, receipt JSON, API paths and `receipt.json` button text are monospace
- the label counter counts "ক্ষ" as one character
- when `/sth` and `/public-key` fail after a click on Refresh, the error is announced and the public
  key copy button is disabled
- at 360 px with the project menu open, Tab moves from the menu button to the first project link;
  at 1024 px the header reads brand, projects, then language and theme
- no horizontal overflow at 320 and 768 px in English and Bengali

### Configuration

There is no config file to edit. Two settings, read from `appsettings.json`, environment variables
or the command line, with these defaults:

| Setting | Environment variable | Default | Docker image |
|---|---|---|---|
| `DeedLog:DatabasePath` | `DeedLog__DatabasePath` | `data/deedlog.db` | `/data/deedlog.db` |
| `DeedLog:KeyPath` | `DeedLog__KeyPath` | `data/log.key` | `/data/log.key` |

Relative paths resolve against the process working directory. `dotnet run --project src/DeedLog.Api`
starts in the project directory, which is why the quickstart data lands in `src/DeedLog.Api/data/`.
The listen address comes from `--urls` or `ASPNETCORE_URLS` (the image uses `http://+:8080`). On
first start the signing key is generated and written with owner-only permissions on Unix. If an
existing key file is readable by group or other, the log warns and tightens it to `0600`. The
batch size (256), queue size (10,000) and request body cap (256 KiB) are constants in the code, not
settings.

## Demo: catching a rewritten leaf

`scripts/demo.sh` runs the whole story end to end. It submits three documents, verifies a receipt,
lets a client remember the tree head, then stops the log, swaps the KYC file's document hash
directly in SQLite, restarts the log on the edited table and submits a fourth document. At startup
the log recomputes every leaf hash from the stored entry, so the edit goes into the tree. This is
the output of a real run (keys, hashes and times differ on every run):

```text
$ scripts/demo.sh

== build

== start the log
public key: OFmm4SDOZ3RA9vIPPd1wkdNIJTRAnQyY7iz7Trhm5mI=

== submit three documents
leaf 0  deed-plot-17.txt  tree size 1  proof 0 hashes
leaf 1  kyc-2291.txt  tree size 2  proof 1 hashes
leaf 2  report-vr-0815.txt  tree size 3  proof 1 hashes

== verify the report's receipt offline, against the file itself
OK: demo-out/docs/report-vr-0815.txt matches the receipt; leaf 2 is in the signed tree of size 3 (root 4447f4477a1af827..., signed 2026-12-11 14:52:43 UTC)

== an edited report no longer matches its receipt
FAIL: demo-out/docs/report-vr-0815-edited.txt hashes to ad4fa5e0c1b008578fde31ea1e6aed566a2c044658b224b518f91d2aa24e7731, the receipt is for dbb1582bb402395fd90a1592cc5a4db46d2719fe28c73694a6601f5508299585

== a client remembers the tree head it has seen
OK: no saved tree head yet, now trusting size 3 and saved it to demo-out/client-state.json

== someone with database access swaps the document hash in leaf 1 (the KYC file)
before: a2550dee845f5a3221c4254052fff891baf9e74abd984edd93b94cd8693954e5
after:  21ae094df206b58cdd2f92b48207f93243424e9cd12143b51ba8f445f55fe72d

== the log restarts on the edited table and keeps accepting documents
leaf 3  lease-4b.txt  tree size 4
old root 4447f4477a1af8277508f3be5f0df85da97b3429de78ae0baf4d3ded4bcd1889 at size 3
new root 52a2fc9dcc76c8c07e5772042009f6c1c7a057cefdfeee567e1f880383f1ccd9 at size 4

== check the new tree head against the old one
FAIL: the tree of size 4 is not an extension of the tree of size 3, the log rewrote its history
FAIL: the tree of size 4 is not an extension of the tree of size 3, the log rewrote its history. Keeping the saved tree head of size 3
check-consistency exit code: 1, follow exit code: 1

== the old receipt still verifies against the tree head it was signed with
OK: demo-out/docs/kyc-2291.txt matches the receipt; leaf 1 is in the signed tree of size 2 (root 7b5c6c1e121f59fc..., signed 2026-12-11 14:52:43 UTC)

demo finished: the rewrite was caught
```

The new tree head is properly signed with the real key, and the log served a consistency proof for
it, but the proof does not connect the new root to the root the client saved. The KYC file's old
receipt still verifies, so the submitter holds a signed head showing what the log contained before
the edit. Comparing that head with the log's current one is what exposes the rewrite.

The same check by hand, with the files the script fetched by curl:

```bash
dotnet run --project src/DeedLog.Cli -- check-consistency \
  demo-out/old-sth.json demo-out/new-sth.json demo-out/proof.json --key demo-out/log.pub
```

### Load

`scripts/load.sh` starts a fresh log and sends N submissions from one `curl --parallel` process
with 32 requests in flight, prints the `leaves` table row count and index range for inspection, and
verifies five sampled receipts with the CLI. Its exit check fails if the returned receipt count or
distinct index count does not match N, or if any sampled receipt fails verification. Historical
measurements from before the .NET 10 retarget (run on .NET 8, 4 cores, Linux, Release build, SQLite
in WAL mode on local disk, not rerun after retargeting):

| Submissions | Wall time | Throughput | Indices | Tree heads signed | Proof size |
|---|---|---|---|---|---|
| 2,000 | 5.20 s | 384/s | 0..1999, no gaps | 133 | 11 hashes |
| 2,000 | 5.79 s | 346/s | 0..1999, no gaps | 136 | 11 hashes |
| 10,000 | 25.17 s | 397/s | 0..9999, no gaps | 622 | 14 hashes |

The tree head count shows the batching: under load the writer drains up to 256 queued entries per
batch into one transaction and one signature, so 10,000 submissions needed 622 signatures. Proof size
is the inclusion proof for leaf 0 and the consistency proof from size 1, both ceil(log2(tree size))
hashes. These are one-machine numbers from a script, not a benchmark.

## API

| Method | Path | What it does |
|---|---|---|
| `GET`, `HEAD` | `/` | The status page described above (HTML). |
| `POST` | `/entries` | Body `{"documentHash": "<64 hex>", "metadata": {"key": "value"}}`. Returns the receipt. |
| `GET` | `/sth` | Current signed tree head. |
| `GET` | `/public-key` | Returns `{"algorithm": "Ed25519", "publicKey": "<base64>"}`. The CLI accepts this JSON as a key file. |
| `GET` | `/proof/inclusion?index=&size=` | Inclusion proof for a leaf in the tree of that size. `size` defaults to the current size. |
| `GET` | `/proof/consistency?from=&to=` | Consistency proof between two sizes. `to` defaults to the current size. |

A receipt looks like this (a real response from a fresh log, with an empty metadata object and the
first leaf, so the inclusion proof is empty):

```json
{
  "leafIndex": 0,
  "entry": {
    "documentHash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "submittedAt": 1797086410120,
    "metadata": {}
  },
  "inclusionProof": [],
  "treeHead": {
    "treeSize": 1,
    "rootHash": "28f0b16e45fc0a24e1bb0e2caf415fe505888798e21767f25360b9e8600d383c",
    "timestamp": 1797086410517,
    "signature": "DugFRg6aOv1MI599o+UtceQseDvyb2eVrRCT6TIzRhs/otbdZlJJ+U4DNYigs547mSc0EvfeOKVOa2Zyxfo2Aw=="
  }
}
```

Both timestamps are Unix milliseconds on the log's clock. `submittedAt` is set once per writer batch,
and the tree head is signed a moment later. Returned hashes are lowercase hex so they can be
compared with `sha256sum` output by eye (submissions accept upper or lower case hex). Ed25519
public keys and signatures are base64.

### Limits and error contract

Metadata is limited to 16 entries, non-empty and non-whitespace keys up to 64 UTF-16 code units, and
values up to 1024 UTF-16 code units. `POST /entries` requires a JSON `Content-Type`
(`application/json` or `application/*+json`) and caps request bodies at 256 KiB (262,144 bytes),
checked against `Content-Length` and again while reading, so chunked bodies are capped too.

Every error is RFC 7807 Problem Details (`application/problem+json`) with `type`, `title`,
`status` and `traceId`, plus a `detail` sentence where the handler gives a reason.

| Status | When |
|---|---|
| 400 | `POST /entries`: empty body, invalid JSON, body is not an object, `documentHash` missing or not 64 hex characters, metadata outside the limits, body could not be read. Proof endpoints: missing or non-numeric parameter, or sizes outside the tree (`index` must be below `size`, `size` and `to` at most the current size, `from` at most `to`). |
| 404 | Unknown path. |
| 405 | Wrong method for a known path, with an `Allow` header. |
| 413 | Request body over 256 KiB. |
| 415 | `POST /entries` with a missing or non-JSON `Content-Type`. |
| 500 | `POST /entries` when the entry was written to storage but the in-memory tree did not take it. The entry may have been recorded and reappears after the restart that follows, so do not resubmit. |
| 503 | `POST /entries` when the log cannot take the entry and nothing was written: the store failed to write, or the writer stopped after an earlier failure. |

Startup is different: if the database cannot be opened, read or turned into a tree (for example the
`leaves` table has a gap in its indices), the process exits instead of serving.

The API has no built-in authentication, no TLS and no rate limiting, so bind it to localhost or
place it behind an authenticated proxy. It also has no lookup by document hash: the receipt in the
`POST /entries` response is the only copy the log hands out.

## CLI

```text
deedlog verify <receipt.json> --key <public-key> [--document <file>]
deedlog check-consistency <old-sth.json> <new-sth.json> <proof.json> --key <public-key>
deedlog follow --log <url> --key <public-key> --state <last-sth.json>
deedlog hash <file>
```

`follow` is the client loop run once: on first use it saves the log's tree head, and after that it
only replaces the saved head with one the log can prove extends it. Exit codes are 0 for verified,
1 for a failed check and 2 for bad input, so it can run from cron. Runs that overlap take turns on
a lock file next to the state file (`<last-sth.json>.lock`), waiting up to 60 seconds before failing
with exit code 2, so a slow run cannot save an older head over a newer one. Unknown options and extra
arguments are errors (exit 2), so a typo such as `--doc` cannot turn a document check into a pass.

## Project layout

```text
src/DeedLog.Core   tree, proofs, tree head signing, entries and receipts. No ASP.NET, no storage.
src/DeedLog.Api    minimal API, the single writer, SQLite storage, the status page (Pages/index.html)
src/DeedLog.Cli    deedlog verify / check-consistency / follow / hash
tests/DeedLog.Tests
scripts/demo.sh    the tamper demo above
scripts/load.sh    the load numbers above
docs/              architecture, decisions, limitations, interview guide
Dockerfile, docker-compose.yml   API only, no other services
```

## Testing

`dotnet test` runs 175 test cases from 104 test methods. The method count comes from the source
attributes: 82 `[Fact]`, 5 `[UnixOnlyFact]` and 17 `[Theory]` methods carrying 88 `[InlineData]`
rows, so 82 + 5 + 88 = 175 cases once theories are expanded. The last run on Linux with the .NET 10
SDK reported 175 passed, 0 failed, 0 skipped. The 5 Unix-only tests skip themselves on Windows,
where nothing has been run. On the sandbox machine used for that run, `DOTNET_SYSTEM_NET_DISABLEIPV6=1`
was set because of its network setup. I did not run without it there.

Line coverage measured with `dotnet test --collect:"XPlat Code Coverage"` (the `coverlet.collector`
package is in the test project), Debug build, test assembly excluded:

| Assembly | Lines covered | Branches |
|---|---|---|
| DeedLog.Core | 463 of 465 (99.6%) | 98.3% |
| DeedLog.Api | 503 of 517 (97.3%) | 96.3% |
| deedlog (CLI) | 236 of 248 (95.2%) | 95.7% |
| All | 1,202 of 1,230 (97.7%) | 474 of 488 (97.1%) |

Coverage says which lines ran, not that the assertions on them are good. It is a one-time
measurement, not a CI gate, and CI does not collect it.

The tree is checked against a naive oracle: a line by line transcription of the RFC 6962 definitions
that rehashes everything from the raw leaves. With fixed seeds, the tests:

- compare the root at every size from 0 to 300, including historical roots after the tree has grown
- verify every inclusion proof for every leaf in every tree size up to 300, and compare proofs with
  the RFC's `PATH` definition (all leaves up to size 40, up to three sampled leaves per size up to 300)
- compare every consistency proof for every `(m, n)` pair up to 64 with the RFC's `PROOF`
  definition, and verify 3,000 random pairs up to 300
- check that flipped bits in leaves, roots or proof elements, wrong indices, and proofs with a hash
  added or removed are all rejected
- rebuild trees with one old leaf rewritten and check the consistency proof from the forged tree
  fails against the honest old root
- check tree head signatures fail on any changed field or a different key

The CT reference tree (the eight leaf tree from the CT C++ and Go test suites) is also included:
all eight roots and a handful of inclusion and consistency proofs, which match. RFC 6962 itself
prints no vectors. The API tests send 300 parallel submissions through the real append path and
check the indices come out as exactly 0..299 with every receipt valid. They also edit stored entry
columns and check the rebuilt root changes. The append worker is tested against a failing store and
a shutdown with entries still queued. The CLI tests run the real `deedlog` binary and check exit
codes for good and bad receipts, malformed JSON, bad arguments and `follow` against a stub log. CI
also runs `scripts/demo.sh`.

## Design decisions and trade-offs

- **Generation follows RFC 6962, verification follows RFC 9162.** RFC 6962 sections 2.1.1 and 2.1.2
  define how to build proofs but not how to check them. RFC 9162 gives iterative verification
  algorithms for the same proofs, and those are what the CLI uses. The awkward cases are
  non-power-of-two sizes, where the right edge of the tree has nodes with no sibling.
- **The whole tree lives in memory.** Every complete subtree hash is cached as the tree grows, so
  any proof is O(log n) hash lookups and appends are amortised O(1). It is rebuilt from the leaves
  table at startup. That is about two 32 byte hashes per leaf plus .NET object overhead, which is
  fine for one firm's documents. Much past that you would move to tiled storage.
- **One writer, batched.** Indices come from a single loop reading a channel, which is the simplest
  way to make them gap free under concurrent writes. Storage is written before the tree, so a failed
  insert rolls back and leaves both unchanged, and the next batch reuses the same indices. If the
  tree fails after the rows are committed, the writer refuses further entries and stops the process,
  and the restart rebuilds the tree from storage. On shutdown, the writer drains entries already
  queued within the host shutdown timeout (30 seconds by default, with a 35-second `stop_grace_period`
  in `docker-compose.yml`). Batching gives one transaction and one signature per batch. Validation
  errors (400), oversized bodies (413), unsupported media types (415), and storage or writer failures
  on `POST /entries` (503) return Problem Details, and startup fails fast if the database cannot be
  loaded.
- **SQLite, hand-written SQL.** One table, five columns, and the queries are easier to read than EF
  would make them. SQLite is enough for a demo and a single node, and the log's integrity comes from
  the tree and the signatures. For production I would swap in Postgres behind the same `ILeafStore`
  interface to get backups, replication and access control.
- **Tree heads are not persisted.** The log signs a fresh one at startup. Clients keep the heads
  they care about, and those are what count as evidence.
- **Ed25519 via NSec.** Small keys and signatures, deterministic signing, and NSec has a clean API
  over libsodium. The signed bytes start with a fixed context string so a tree head signature cannot
  be reused as a signature over anything else.
- **The key is a file next to the database.** Fine for a demo. In practice it belongs in a KMS or
  HSM, because the key is the operator's identity.

### Cut from v1, planned for v2

- **Witnesses and gossip.** Independent parties who co-sign tree heads after checking consistency.
- **Tiled storage** (as in Sigsum and the newer CT logs) instead of an in-memory tree.
- **Key rotation.** One key for the life of the log right now.
- **A UI.** Everything is curl and the CLI.
- **Storing documents.** Deliberately out of scope. The log proves a hash existed, keeping the
  document is the submitter's job, and not holding contracts or KYC files is a feature.

## Limitations

- **A single operator can still show different trees to different clients.** Consistency proofs stop the log changing history for a client that keeps checking, but
  nothing stops it giving client A one tree and client B another, as long as it keeps each story
  straight. Witnesses comparing tree heads (gossip) are the fix, and v1 does not have them.
- The timestamp is the log's own clock. It proves the log had the hash no later than the signed
  tree head time, not when the document was written.
- A client that never saved a tree head cannot detect a rewrite that happened before it first
  looked. Receipts protect what was logged after you started keeping them.
- If the signing key leaks, whoever holds it can sign forged tree heads. Clients with older heads
  still catch inconsistent ones, but new clients cannot tell.
- If the operator loses or rewrites the database, the log cannot recover. DeedLog only makes that
  visible.
- Nothing runs the checks for you. `verify`, `check-consistency` and `follow` have to be run, for
  example from cron, by someone who kept a receipt or a saved tree head.
- There is no authentication, TLS or rate limiting, no lookup of a receipt by document hash, and no
  duplicate detection: submitting the same hash twice makes two leaves. If a response is lost after
  the entry was committed, the submitter cannot ask for the receipt again.
- One writer on one node, with the whole tree in memory and a startup that reads every row. There
  is no replication, and the load figures above predate the .NET 10 retarget.

### What has not been verified

- `docker compose up` and the container image: no Docker daemon was available where these docs
  were last checked. CI only builds the image.
- `scripts/load.sh` has not been rerun since the move to .NET 10.
- Windows and macOS.
- The CI badge points at `IMRAN104/deedlog` on GitHub. This working copy has no remote, so I have
  not seen the workflow run.
- `dotnet test`, `dotnet format --verify-no-changes` and `scripts/demo.sh` were run on Linux and
  passed.

More detail is in [docs/limitations.md](docs/limitations.md).

## License

MIT, see [LICENSE](LICENSE).
