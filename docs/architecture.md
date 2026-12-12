# Architecture

This page describes how DeedLog is put together today. Everything here was checked against the
source in `src/`. For the reasons behind the choices, see [decisions.md](decisions.md). For what the
design does not cover, see [limitations.md](limitations.md).

## Components

Three projects and one test project, in `DeedLog.sln`:

| Project | Depends on | Responsibility |
|---|---|---|
| `src/DeedLog.Core` | NSec (Ed25519) | Merkle tree, proof generation and verification, leaf encoding, tree head signing, receipts, JSON hex converters. No ASP.NET, no storage. |
| `src/DeedLog.Api` | Core, Microsoft.Data.Sqlite | HTTP endpoints, the single append writer, SQLite storage, signing key file handling. |
| `src/DeedLog.Cli` | Core | `deedlog verify`, `check-consistency`, `follow`, `hash`. Runs on the client side and never needs the database. |
| `tests/DeedLog.Tests` | all three | xUnit tests, including a naive RFC 6962 oracle. |

The split matters because the CLI and the API share exactly the same Core code. A receipt that the
API produces is checked by the same leaf encoding and the same proof verifier that a client runs.

### Core

| File | What it holds |
|---|---|
| `MerkleHash.cs` | `Leaf` (SHA-256 of `0x00 \|\| data`), `Node` (SHA-256 of `0x01 \|\| left \|\| right`), `Empty` (SHA-256 of the empty string), constant-time `AreEqual`. |
| `MerkleTree.cs` | Append-only in-memory tree. Produces roots for any size up to the current one, inclusion proofs, consistency proofs. Not thread safe. |
| `ProofVerifier.cs` | `VerifyInclusion` and `VerifyConsistency`, iterative algorithms from RFC 9162. They need only the proof and the roots, not the tree. |
| `LogEntry.cs` | The logged record (document hash, log timestamp in Unix milliseconds, metadata), the binary leaf layout, and metadata limits. |
| `SignedTreeHead.cs` | The signed tree head record, its signed byte layout, `HasValidSignature`, and `TreeHeadSigner` (Ed25519 via NSec). |
| `Receipt.cs` | `Receipt` and `ConsistencyProof` records, plus `LogChecks.VerifyReceipt` and `LogChecks.VerifyExtension`, which the CLI calls. |
| `Hex.cs` | Lowercase hex encode, strict 64 character hash decode, and the System.Text.Json converters used on the wire. |

### Api

| File | What it holds |
|---|---|
| `Program.cs` | Service wiring, startup load, the five endpoints, request body handling. |
| `EntryAppender.cs` | A `BackgroundService` that owns the queue and is the only caller of `TransparencyLog.Append`. |
| `TransparencyLog.cs` | The in-memory tree plus the latest signed tree head behind a lock. Signs a head after every batch. |
| `Storage/SqliteLeafStore.cs` | `ILeafStore` implementation: one `leaves` table, one transaction per batch. |
| `SigningKeyFile.cs` | Loads or creates the Ed25519 private key file. |

### Cli

`Program.cs` dispatches the four commands and maps outcomes to exit codes. `Args.cs` holds a strict
argument parser and file helpers (JSON read, atomic JSON write, lock file, key file reader).

## Startup

`Program.cs` runs these steps in order, and the process exits if any of them throws:

1. Read `DeedLog:DatabasePath` and `DeedLog:KeyPath` from configuration (defaults
   `data/deedlog.db` and `data/log.key`).
2. Load or create the signing key (see "Signing key file" below).
3. `store.InitializeAsync()`: create the directory, set `PRAGMA journal_mode = WAL`, create the
   `leaves` table if it is missing.
4. `store.LoadAllAsync()`: read all rows ordered by `leaf_index`. If an index does not equal the
   running count, throw `InvalidDataException` (a gap or a duplicate-then-skip in the table).
5. For every row, rebuild the leaf hash from the entry columns with `LogEntry.LeafHash()`. If it
   differs from the stored `leaf_hash` column, log a warning and use the recomputed value.
6. `TransparencyLog.Load(leafHashes)`: build a fresh `MerkleTree` off to the side, then sign a tree
   head for it (current time) and publish both. A second call throws.
7. Start the host, which starts `EntryAppender`.

Step 5 is the important one. The tree commits to the entry columns, not to the stored `leaf_hash`.
Editing a row's `document_hash` and restarting changes the root. Editing only `leaf_hash` changes
nothing except a warning. `scripts/demo.sh` shows the first case, and
`Editing_an_entry_column_changes_the_rebuilt_root` in `ApiTests.cs` tests it.

## Data flow for one submission

```mermaid
sequenceDiagram
    participant H as HTTP handler
    participant Q as Channel (bounded)
    participant W as EntryAppender loop
    participant S as SqliteLeafStore
    participant L as TransparencyLog

    H->>H: check Content-Type, read body up to 256 KiB, parse, validate
    H->>Q: SubmitAsync writes Pending (waits if the queue is full)
    H->>H: await the Pending completion source
    W->>Q: read up to 256 pending items
    W->>W: indices = log.Size + i, one timestamp for the batch, leaf hashes
    W->>S: AppendAsync(batch) in one transaction
    alt store fails
        W-->>H: fail every item in the batch (503 to callers)
    else store succeeds
        W->>L: Append(leaf hashes): add to tree, sign one head
        W->>L: InclusionProof per item against the new size
        W-->>H: complete each item with its receipt
    end
    H-->>H: 200 with the receipt JSON
```

Details that are easy to miss:

- **Validation order in the handler.** Content-Type (415), declared `Content-Length` over the cap
  (413), streaming read that also enforces the cap for chunked bodies (413), Kestrel's own
  `BadHttpRequestException` for 413 and 400, empty body (400), JSON parse (400), `documentHash`
  must be exactly 64 hex characters (400), metadata limits (400). Only then is anything queued.
- **Queue.** `Channel.CreateBounded` with capacity 10,000, `FullMode = Wait`, single reader. When the
  queue is full, `SubmitAsync` waits instead of failing, so callers see latency rather than an error.
- **Batch.** The loop reads up to 256 items that are already queued (`TryRead`, no waiting for more
  to arrive). Under light load a batch is one item.
- **Index assignment.** `firstIndex = log.Size`, item `i` gets `firstIndex + i`. This is only safe
  because there is exactly one writer.
- **Timestamp.** One `SubmittedAt` (Unix milliseconds from the injected `TimeProvider`) per batch.
  The signed tree head gets its own timestamp when it is signed, a moment later.
- **Write order.** Storage first, tree second. If the transaction fails, the tree was never
  touched and the next batch reuses the same indices.
- **Broken state.** If the store commit succeeded but adding to the tree or signing threw, the
  appender sets `_broken`, fails the batch, completes the channel and calls
  `IHostApplicationLifetime.StopApplication()`. A restart rebuilds the tree from the table.
  Entries still queued, and any later submission, are rejected.
- **Caller cancellation.** If the HTTP caller disconnects after the item was queued, the entry is
  still logged. The caller just never sees the receipt.
- **Shutdown.** When the host stops the service, the loop completes the channel writer and then
  keeps appending whatever is already queued, within the host shutdown timeout.

## Reads

`GET /sth` returns the latest head from a `Volatile.Read`, with no lock. Proof endpoints take the
tree lock briefly. `TransparencyLog` guards the `MerkleTree` with one `lock`, so a proof request
cannot see a half-appended batch.

Proof endpoints read `log.Size` once and use that for validation and the error message. A batch may
land at any moment, and the tree is never smaller than the head that was last signed.

## Merkle tree

### Structure

`MerkleTree` keeps `_levels`, a list of lists of hashes. `_levels[0]` is the leaf hashes.
`_levels[k][i]` is the root of the perfect subtree over leaves `[i * 2^k, (i + 1) * 2^k)`.

Append adds the leaf to level 0. Then, while the new leaf's index is odd, it hashes the two
siblings into a parent and appends that to the next level. That is the usual binary counter carry,
so a single append does amortised constant work (a run of carries is paid for by the appends that
did not carry).

### Root of any size

`SubtreeHash(start, count)` returns the RFC 6962 `MTH(D[start:start+count])`:

- If `count` is a power of two, the answer is a cached entry in `_levels`.
- Otherwise split at `k`, the largest power of two strictly smaller than `count`, and hash the
  two halves. The left half is always a power of two, so it is cached. The right half recurses.

That recursion visits one node per level on the right edge, so a root, an inclusion proof or a
consistency proof costs O(log n) hash lookups plus O(log n) node hashes.
`RootHash(size)` works for any earlier size too, which is what lets the server answer a consistency
proof for a client's old size.

### Proof generation

Both follow RFC 6962 section 2.1 directly:

- **Inclusion** (`AddPath`): `PATH(m, D[n])`. Split at `k`. If the leaf is in the left part,
  recurse left and append the hash of the right part. Otherwise recurse right and append the hash
  of the left part. The result is ordered from the leaf upwards.
- **Consistency** (`AddSubproof`): `SUBPROOF(m, D[n], b)`. The boolean `completeOldTree` is the
  RFC's `b`. While the recursion is still on the whole old tree, its root is left out because the
  verifier already holds it. `ConsistencyProof(0, n)` and `ConsistencyProof(n, n)` are empty by
  definition here (the RFC does not define a proof from the empty tree).

### Proof verification

`ProofVerifier` uses the iterative algorithms from RFC 9162 sections 2.1.3.2 and 2.1.4.2. RFC 6962
says how to build proofs but not how to check them.

Inclusion: keep two counters, `fn` (the leaf's position at the current level) and `sn` (the position
of the last node at that level). For each proof hash `p`:

- if `fn` is odd or `fn == sn`, `p` is a left sibling: `r = Node(p, r)`. Then, while `fn` is even
  and not zero, shift both counters right. That skips the levels on the right edge where the node
  had no sibling and was carried up unchanged;
- otherwise `p` is a right sibling: `r = Node(r, p)`;
- in both cases shift both counters right once more.

At the end, `sn` must be zero and `r` must equal the claimed root. A proof with extra or missing
hashes fails on `sn` or on the root comparison.

Consistency: the same walk, run twice at once. If the old size is a power of two, the old root is
prepended to the proof (the generator omitted it). The verifier recomputes the old root `fr` and
the new root `sr` from the same path, and both must match the roots the caller supplied. Special
cases: an old size of 0 needs an empty proof and the empty root; equal sizes need an empty proof
and equal roots.

## Wire formats

### Leaf data (hashed into the tree)

All integers are big-endian.

| Bytes | Field |
|---|---|
| 1 | format version, `0x00` |
| 8 | `SubmittedAt`, signed 64 bit, Unix milliseconds UTC |
| 32 | raw document SHA-256 |
| 2 | number of metadata pairs |
| per pair | 2 byte key length, key (UTF-8), 4 byte value length, value (UTF-8) |

Pairs are sorted by key with `StringComparer.Ordinal`, so JSON field order does not change the hash.
Limits enforced at the API: 16 pairs, key 1 to 64 UTF-16 code units and not whitespace-only, value
at most 1024 UTF-16 code units. The leaf hash is `SHA256(0x00 || leaf data)`.

### Tree head signature

The signed bytes are the ASCII string `deedlog tree head v1` plus a NUL byte, then the 8 byte
timestamp, the 8 byte tree size and the 32 byte root. The signature is Ed25519. A tree size of 0 is
only accepted with the empty root (`SHA256("")`), both when signing and when verifying.

### JSON

- Hashes (document hash, root hash, proof elements, leaf hash) are lowercase hex strings.
- Signatures and the public key are base64.
- Field names are camelCase (`JsonSerializerDefaults.Web`).
- A receipt is `{ leafIndex, entry: { documentHash, submittedAt, metadata }, inclusionProof: [...],
  treeHead: { treeSize, rootHash, timestamp, signature } }`.

## Client side

### verify

`LogChecks.VerifyReceipt` does three things, in this order, and the CLI exits 1 on the first
failure:

1. Checks the tree head signature against the given public key (the key must be 32 bytes).
2. Rebuilds the leaf hash from the entry in the receipt. It never trusts a leaf hash it was given.
3. Verifies the inclusion proof from that leaf to the signed root.

With `--document`, the CLI also hashes the file and compares it to the entry's `documentHash`.
That comparison happens only after the receipt itself verified.

### check-consistency and follow

`LogChecks.VerifyExtension(trusted, candidate, proof, publicKey)` accepts a new head only if:

1. both heads carry valid signatures for the key,
2. the candidate is not smaller than the trusted head (smaller means "rolled back"),
3. the proof is for exactly the sizes of the two heads, and is present if the tree grew,
4. `VerifyConsistency` accepts the proof against the two roots.

`deedlog follow` is this run once, with state:

```mermaid
stateDiagram-v2
    [*] --> Locked: take state.json.lock (wait up to 60 s)
    Locked --> Fetched: GET /sth (10 s HTTP timeout)
    Fetched --> Rejected: signature invalid
    Fetched --> Saved: no state file yet, save the head
    Fetched --> Loaded: state file exists
    Loaded --> Rejected: saved head not signed by this key
    Loaded --> Proof: tree grew, GET /proof/consistency
    Loaded --> Compared: same size or smaller
    Proof --> Compared
    Compared --> Saved: extension verified, replace state file
    Compared --> Rejected: not an extension, keep the old head
    Saved --> [*]: exit 0
    Rejected --> [*]: exit 1
```

The state file is written to a temporary name and renamed over the old one, so a crash does not
leave a half-written head (it is not fsynced against power loss). The lock is a separate
`<state>.lock` file because the state file itself is replaced by rename.

Exit codes: 0 verified, 1 a check failed, 2 bad input (usage errors, unreadable or malformed files,
HTTP errors, lock timeout).

## Storage

One table:

```sql
CREATE TABLE IF NOT EXISTS leaves (
    leaf_index    INTEGER PRIMARY KEY,
    document_hash TEXT    NOT NULL,   -- hex
    submitted_at  INTEGER NOT NULL,   -- Unix milliseconds
    metadata      TEXT    NOT NULL,   -- JSON object
    leaf_hash     TEXT    NOT NULL    -- hex, informational
);
```

`PRAGMA journal_mode = WAL` is set at initialization. `AppendAsync` inserts a whole batch in one
transaction, so a batch lands completely or not at all. There is no `UPDATE` or `DELETE` anywhere in
the code, but nothing in SQLite stops someone with file access from running one. That is the threat
the tree exists to expose, not one the storage layer prevents.

Tree heads are not stored. Each start signs a new head for the rebuilt tree.

## Signing key file

`SigningKeyFile.LoadOrCreate(path, logger)`:

- If the file exists, load it (base64 of the 32 byte raw private key). On Unix, if group or other
  have any permission bits, log a warning and `chmod` it to `0600`.
- If the path is a directory, throw.
- Otherwise generate a key, write it to a sibling temp file created with mode `0600`, then publish
  it with the POSIX `link(2)` call, which fails atomically if the target already exists. If another
  process won the race (`EEXIST`), discard the new key and load the winner's. Any other `link`
  error throws. On Windows it uses `File.Move` without overwrite and does not set permissions.
- The temp file is removed in a `finally` block.

## Configuration

| Setting | Where | Default | Notes |
|---|---|---|---|
| `DeedLog:DatabasePath` | appsettings or env `DeedLog__DatabasePath` | `data/deedlog.db` | Relative paths resolve against the process working directory. Docker image sets `/data/deedlog.db`. |
| `DeedLog:KeyPath` | appsettings or env `DeedLog__KeyPath` | `data/log.key` | Docker image sets `/data/log.key`. |
| URLs | `--urls`, `ASPNETCORE_URLS` | ASP.NET default | Docker image sets `http://+:8080`. |

Compiled-in constants, not configurable: 256 entries per batch, queue capacity 10,000, request body
cap 256 KiB, metadata limits above, CLI lock wait 60 s, CLI HTTP timeout 10 s.

## CI and scripts

`.github/workflows/ci.yml` runs on every push and pull request: restore, `dotnet format
--verify-no-changes`, Release build, tests, `scripts/demo.sh`, and `docker build .`. The workflow
builds the Docker image but does not start a container from it.

`scripts/demo.sh` is the end-to-end tamper story and exits non-zero if the rewrite is not caught.
`scripts/load.sh` is a one-machine sanity check, not a benchmark.
