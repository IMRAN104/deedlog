# Design decisions

Each entry gives the choice, why it was made, what was not chosen, and what it costs. The "not
chosen" lists are the realistic alternatives for this kind of system, with the reasons they do not
fit the scope. They are not a record of meetings. See [architecture.md](architecture.md) for how
each piece works and [limitations.md](limitations.md) for what remains open.

## 1. An RFC 6962 Merkle tree, not a hash chain

**Choice.** Entries are leaves of a Merkle tree with the Certificate Transparency hashing rules
(`0x00` prefix for leaves, `0x01` for nodes).

**Why.** A tree gives two logarithmic proofs: that one entry is in a given tree head, and that a
newer head extends an older one. A client can check both without downloading the log.

**Not chosen.**

- *A linear hash chain* (each row hashes the previous row). Tamper evidence is the same, but proving
  that one entry is in the log means handing over every later entry, and checking that a new head
  extends an old one means replaying everything between them.
- *Signing every row on its own.* Proves that the operator once signed that row. Says nothing about
  deletion, reordering or a different history shown to someone else.
- *A custom tree format.* RFC 6962 is specified, has public reference test vectors and has years of
  deployed use, so there is no reason to invent one.

**Trade-off.** Proof generation and verification are fiddly at sizes that are not a power of two.
That is why the tests compare against a naive oracle (decision 12).

## 2. Domain separation between leaves and nodes

**Choice.** `SHA256(0x00 || leaf data)` for leaves and `SHA256(0x01 || left || right)` for nodes.

**Why.** Without prefixes, the 64 bytes of two child hashes are also a valid leaf, so an interior
node could be presented as a logged entry (a second preimage attack on the tree). With prefixes the
two hash inputs can never collide by construction. `MerkleTreeTests` has a test that an interior node
hash differs from the leaf hash of the same concatenated bytes.

**Trade-off.** None worth noting. One byte per hash.

## 3. Generate proofs with RFC 6962, verify with RFC 9162

**Choice.** Proof generation follows the recursive `PATH` and `SUBPROOF` definitions of RFC 6962
sections 2.1.1 and 2.1.2. Verification in `ProofVerifier` follows the iterative algorithms of
RFC 9162 sections 2.1.3.2 and 2.1.4.2.

**Why.** RFC 6962 defines how to build proofs but not how to check them. RFC 9162 specifies
iterative checks for the same proof format. Generation stays a near literal transcription of the
RFC, which is easy to compare with the naive oracle, and verification does not need the tree.

**Not chosen.** Writing an ad hoc verifier from the generator's recursion. The right-edge cases
(nodes with no sibling) are where hand-rolled verifiers go wrong, and RFC 9162 already solved them.

**Trade-off.** Two RFCs to read instead of one. The proof format is the same, so a proof from this
log is also what an RFC 9162 verifier expects.

## 4. Verifiers rebuild the leaf from the entry

**Choice.** A receipt carries the entry (document hash, timestamp, metadata). `verify` recomputes
the leaf bytes and hash from it. It never reads a leaf hash from the receipt. At server startup the
leaf hashes are likewise recomputed from the stored columns and the stored `leaf_hash` is not
trusted.

**Why.** If a verifier accepted a supplied leaf hash, the receipt would prove nothing about the
entry fields. If the server trusted the stored hash column, someone editing `document_hash` in
SQLite and leaving `leaf_hash` alone would leave the tree unchanged and the edit would be silent.
Recomputing makes the entry columns the thing the tree commits to, so any edit changes the root.

**Trade-off.** Startup has to hash every row. The leaf layout becomes part of the public format and
cannot change without bumping its version byte. That is why the layout is fixed and documented
(`LogEntry.ToLeafData`).

## 5. A fixed binary leaf layout, not JSON

**Choice.** Version byte, 8 byte big-endian timestamp, 32 byte document hash, 2 byte pair count, then
length-prefixed UTF-8 key and value pairs sorted by `StringComparer.Ordinal`.

**Why.** The bytes that get hashed must be identical for every party on every platform. JSON
serialisation has many equally valid forms (spacing, key order, escapes, number formats), so hashing
"the JSON" would need a canonicalisation scheme such as RFC 8785 and a verifier that implements it.
Length prefixes make the encoding unambiguous: no choice of key and value strings can shift bytes
from one field into the next. Sorting makes metadata order irrelevant.

**Not chosen.** Canonical JSON, Protocol Buffers, CBOR. Each adds a dependency or a canonicalisation
rule to get what a short fixed layout already gives.

**Trade-off.** The format is hand-rolled, so every other implementation has to be written from the
spec in `docs/architecture.md` and `LogEntry.cs`. Ordinal sort is by UTF-16 code unit, a .NET detail
that another language would have to reproduce. Metadata is capped at 16 pairs to keep entries small.

## 6. One writer, a bounded channel, and batching

**Choice.** `POST /entries` hands the entry to a `System.Threading.Channels` queue (capacity 10,000).
One background loop drains up to 256 queued entries, assigns consecutive indices, writes them in one
SQLite transaction, appends them to the tree and signs one tree head for the batch.

**Why.** Leaf indices must be gap free and match tree order. With one writer that is a counter, not a
coordination problem. Batching amortises the two expensive steps, the database commit and the
Ed25519 signature, across whatever arrived while the last batch was running. The bounded queue
turns overload into waiting, not unbounded memory growth.

**Not chosen.**

- *A lock around "insert and append" in each request.* Also correct, but every request pays a
  commit and a signature, and request threads queue on the lock instead of on a channel.
- *Database-assigned indices (autoincrement or a sequence).* The stored index must equal the
  leaf's position in the tree, so tree appends would still need to be serialised in the same
  order. Some databases also skip sequence values on rollback.
- *Multiple writers with optimistic retries.* More moving parts than a single-process log needs.

**Trade-off.** Throughput is capped by one loop on one node. The writer is the single point of
failure and there is no horizontal scaling. Under light load each batch is one entry, so each
submission still costs one commit and one signature.

## 7. Write storage first, then the tree, and stop on divergence

**Choice.** In each batch the rows are committed to SQLite before the in-memory tree is touched. If
the commit fails, nothing else happened and the next batch reuses the same indices. If the commit
succeeds but adding to the tree or signing throws, the appender marks itself broken, fails the batch,
rejects everything after it, and asks the host to stop. A restart rebuilds from the table.

**Why.** The tree can be rebuilt from storage, but storage cannot be rebuilt from the tree. Writing
the durable side first means the worst failure leaves extra rows that a restart picks up, and never
leaves a signed head for rows that do not exist. Continuing after a divergence would hand out
indices already in the table.

**Not chosen.** Tree first, then storage. A storage failure would leave a signed head and receipts
for entries that were never saved.

**Trade-off.** A submitter whose batch was committed but failed afterwards gets a 503 although the
entry is in the log. They do not have a receipt and the API has no lookup by document hash (see
limitations). The tests cover the failing store case and the stop-on-divergence case.

## 8. The whole tree in memory

**Choice.** `MerkleTree` caches every complete subtree hash in per-level lists, rebuilt from the
leaves table at startup.

**Why.** Every proof and every historical root becomes a handful of cache lookups and at most
O(log n) node hashes. It costs about two 32 byte hashes per leaf plus .NET object overhead. It also
keeps the tree code small and easy to test against the oracle.

**Not chosen.**

- *Recompute from leaves on every request.* O(n) per proof.
- *Tiled storage* (as used by Sigsum and newer CT logs). The right answer for a large public log,
  with far more code, and not needed for one firm's documents. It is listed as a v2 item.
- *Only keep the frontier* (the O(log n) rightmost hashes). Enough for appending and the current
  root, but not for proofs about arbitrary earlier leaves or sizes.

**Trade-off.** Memory grows with the log, and startup time grows with the number of rows. The code
indexes lists with `int` casts, so the tree cannot exceed the `int` range of leaves, though memory
would run out well before that. Both are fine at the intended scale and wrong for a log with
hundreds of millions of entries.

## 9. SQLite with hand-written SQL

**Choice.** One table, five columns, `Microsoft.Data.Sqlite`, behind a three method `ILeafStore`
interface.

**Why.** There are three queries (create, read all in order, insert a batch). An ORM adds more
surface than the SQL it replaces. SQLite needs no server, so `docker compose up` runs only the API.
The log's integrity does not come from the database. It comes from the tree and the signatures.

**Not chosen.** Entity Framework (more machinery than three statements justify). PostgreSQL for the
demo (needs a second service, and the goal was a compose file that runs the API alone). A flat append-only file
(would also work, but SQLite gives transactions and a table readable from the `sqlite3` shell, which
the demo uses).

**Trade-off.** SQLite is a single node store with a single writer, which matches decision 6. For
production, the interface lets Postgres replace it to get backups, replication and access control.
Nothing in the repo implements that, and it has not been tried.

## 10. Do not persist tree heads

**Choice.** The server signs a fresh tree head at startup and after each batch. It does not store
old heads.

**Why.** The server's old heads are worthless as evidence against the server: an operator who
rewrites the database can rewrite a stored head table too. The evidence is the heads that clients
and receipt holders keep. The server only needs to serve the latest one.

**Trade-off.** After a restart the head has the same size and root but a new timestamp and
signature. A client that cares about the exact bytes of an old head must keep it. Receipts embed the
head they were signed with, so they stay verifiable.

## 11. Ed25519 through NSec, with a context string

**Choice.** NSec.Cryptography (a libsodium wrapper) for Ed25519. The signed payload begins with the
fixed bytes `deedlog tree head v1` and a NUL, followed by timestamp, size and root.

**Why.** Ed25519 has small keys and signatures, no per-signature randomness to get wrong, and is
fast enough that one signature per batch is not a concern. A fixed context prefix means a signature
over a tree head can never be valid as a signature over some other message the same key might sign
later.

**Not chosen.** RSA (large keys, slower, more parameters). ECDSA (needs a good nonce on every
signature). Hand-rolled crypto, which is not an option.

**Trade-off.** NSec wraps native libsodium, which comes in through the `libsodium` NuGet package,
so there is native code under the managed API. The key is a raw base64 file on disk (decision 13).

## 12. Test against a naive oracle with fixed seeds

**Choice.** `NaiveMerkle` is a direct transcription of the RFC definitions that rehashes everything
from raw leaves. The tree is compared with it at every size from 0 to 300, every inclusion proof is
verified and compared to the RFC `PATH`, and consistency proofs are compared to the RFC `PROOF`
for every pair up to size 64 plus 3,000 random pairs up to 300. Random trees use fixed seeds.

**Why.** The failure mode of this code is a wrong proof at an awkward size, which looks fine at
sizes 1, 2, 4 and 8. Comparing with an implementation too simple to get wrong is the cheapest
strong check. Fixed seeds make a failure reproducible.

**Not chosen.** Hand-picked sizes only. FsCheck (a reasonable choice, but hand-rolled randomised
tests with fixed seeds need no extra dependency). Inventing RFC vectors: RFC 6962 prints none, so
the test uses the eight leaf tree from the CT reference test suites instead.

**Trade-off.** The oracle and the tree share one author, so a misreading of the RFC would appear in
both. The CT reference roots and proofs are the independent check against that.

## 13. The signing key is a file beside the database

**Choice.** A base64 file, created with owner-only permissions on first start, published with
`link(2)` so two starting processes cannot overwrite each other, tightened to `0600` on load if it
is looser.

**Why.** It runs with no setup and keeps the demo self-contained. The creation path is careful
because the key is the log's identity.

**Not chosen.** A KMS, an HSM, or a passphrase-protected key. All are better for production and
none can be required for `docker compose up` on a laptop.

**Trade-off.** Anyone who can read the file can sign tree heads as the log. Stated in the README
and in limitations. On Windows the permission step is skipped.

## 14. A strict API and a strict CLI

**Choice.** The API returns RFC 7807 Problem Details for 400, 413, 415 and 503. It requires a JSON
`Content-Type` and caps request bodies at 256 KiB (checked on `Content-Length` and while streaming,
so chunked bodies are limited too). The CLI rejects unknown options, repeated options and extra
arguments with exit code 2.

**Why.** The log is meant to be evidence, so ambiguous input is worse than rejected input. A typo
such as `--doc` for `--document` would otherwise turn a document check into a plain receipt check
that passes. A distinct exit code 2 for bad input keeps "the check failed" (1) separate from "the
check could not run" (2), which matters when the CLI runs from cron.

**Trade-off.** Stricter than many tools. A client that sends `text/plain` gets a 415 even if the
body is valid JSON.

## 15. A client loop that only moves forward

**Choice.** `deedlog follow` saves the first head it sees, then replaces the saved head only with one
that is signed and provably extends it. A failed check keeps the saved head. Overlapping runs wait
on a lock file.

**Why.** A monitor that overwrites its saved head with whatever the log serves would forget the
evidence at the moment it is needed. The lock stops a slow run from saving an older head over a
newer one.

**Trade-off.** If the log legitimately needs to be reset (for example, after a disaster), clients
have to delete their state file by hand. That is the intended behaviour: a reset is
indistinguishable from a rewrite.

## 16. Scope cuts

Deliberately not built, and why:

| Not built | Reason |
|---|---|
| Witnesses and gossip | Needs other independent parties and a protocol. It is the fix for split views (limitations). |
| Tiled storage | Needed only at a scale this project does not target. |
| Key rotation | Needs a key transition format that old receipts can still verify against. |
| Authentication, rate limiting, TLS | Left to a reverse proxy in front of the API. |
| A UI | The CLI and curl are enough to show the idea. |
| Storing documents | The log proves a hash existed. Holding contracts or KYC files would add a liability and is not the point. |
| Lookup by document hash | Not needed for the verification flow, which is driven by the receipt. |
