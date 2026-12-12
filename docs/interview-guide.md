# Interview guide

Questions an interviewer is likely to ask about DeedLog, with short answers grounded in this code.
Each answer points at the file to open if asked to show it. Follow-ups are listed under each
question. Where the honest answer is "this is a limit", it says so. Background reading:
[architecture.md](architecture.md), [decisions.md](decisions.md), [limitations.md](limitations.md).

## The pitch

**Give me the 30 second version.**

DeedLog is an append-only audit log for document hashes. Each submission goes into a Merkle tree
built the way Certificate Transparency logs build theirs (RFC 6962). The log signs the tree head
with Ed25519 and returns a receipt with an inclusion proof. Anyone with the receipt and the log's
public key can check offline that the entry is in a signed tree. A client that saved an earlier
tree head can check that a later one only adds entries at the end. So tampering with the database
shows up as a failed check, and you do not have to trust the operator's tables.

**Why did you build it?**

At VettifyNG we produced verification reports that lawyers relied on. If a client disputed a report
months later, we had no way to prove we had not edited it. An audit table can be edited by whoever
can edit the data, and `updated_at` moves with it. The wider version is forged or back-dated land
deeds. I built the thing I wanted then, with a deliberately small scope.

**What does it not do?**

It does not store documents, does not identify who submitted, does not stop someone logging a false
document, and one operator can still show different trees to different clients. Witnesses would fix
the last one and I have not built them. See [limitations.md](limitations.md).

## Merkle tree and proofs

**What is in a leaf, and what is the leaf hash?**

The leaf data is a version byte, the log's timestamp as 8 bytes, the 32 byte document SHA-256, a
2 byte metadata count, and length-prefixed UTF-8 key and value pairs sorted by key. The leaf hash is
`SHA256(0x00 || leaf data)`. See `LogEntry.ToLeafData` and `MerkleHash.Leaf`.

- *Why not hash JSON?* JSON has many equivalent spellings, so every verifier would need a
  canonicalisation scheme. A fixed layout with length prefixes is unambiguous.
- *Why sort the metadata?* So the same metadata hashes the same way whatever order the JSON arrived in.
- *What breaks if the layout changes?* Every existing leaf hash. It needs a new version byte and
  verifiers that understand both.

**Why the 0x00 and 0x01 prefixes?**

Without them, the 64 bytes of two child hashes are also a valid leaf. Someone could present an
interior node as a logged entry and produce a working inclusion proof for it, which is a second
preimage attack on the tree. With distinct prefixes, leaf and node hashes cannot collide by
construction. There is a test for it in `MerkleTreeTests`.

**How does an inclusion proof work?**

The proof is the sibling hashes on the path from the leaf to the root, ordered from the leaf up. The
verifier hashes the leaf with the first sibling, then the result with the next, and so on, and
compares the final value with the signed root. It is O(log n) hashes. See `ProofVerifier.VerifyInclusion`.

- *How does the verifier know whether each sibling goes left or right?* From the leaf index and the
  tree size, using the two counters `fn` and `sn` from RFC 9162. The proof carries no direction bits.
- *What happens at a size that is not a power of two?* The right edge of the tree has nodes with no
  sibling. The verifier skips those levels (`AdvanceRightEdge`). This is where hand-written
  verifiers break, which is why I used the RFC 9162 algorithm and tested every leaf at every size up
  to 300.
- *Can a proof have extra hashes?* No. The verifier fails if it runs out of levels before it runs
  out of hashes, and fails if levels remain after the hashes end.

**What is a consistency proof and what does it prove?**

It is the set of hashes that lets a client rebuild both the old root and the new root. If both
rebuilt roots match the two signed heads, the new tree is the old tree with leaves appended. If
anyone edited, removed or reordered an old leaf, no such proof exists. See
`ProofVerifier.VerifyConsistency` and `MerkleTree.ConsistencyProof`.

- *Does it prove the log is honest?* No. It proves this log's later head extends this log's earlier
  head. It says nothing about what the log told other clients.
- *What if the old size is zero or equal to the new size?* An empty tree is extended by anything,
  with an empty proof, provided the old root is the empty root. Equal sizes need an empty proof and
  equal roots.
- *Why does the generator sometimes leave out a hash?* When the old tree is a perfect subtree of the
  new one, its root is already in the client's hands, so the RFC leaves it out. The verifier adds
  it back when the old size is a power of two.

**RFC 6962 or RFC 9162?**

Both. Proof generation follows RFC 6962 sections 2.1.1 and 2.1.2. RFC 6962 gives no verification
algorithm, so verification follows the iterative algorithms in RFC 9162. The proof format is the
same.

**How do you know the tree is right?**

Three layers. A naive oracle in `NaiveMerkle.cs` transcribes the RFC definitions and rehashes from
raw leaves. The tree matches it at every size from 0 to 300. Every inclusion proof for every leaf at
every size up to 300 verifies, and matches the RFC `PATH`. Consistency proofs match the RFC `PROOF`
for every pair up to size 64 and for 3,000 random pairs up to 300. Then tampering tests flip bits in
leaves, roots and proof hashes, add or remove proof hashes, and rewrite an old leaf, and expect
rejection. Last, the roots and a few proofs of the CT reference eight leaf tree match.

- *The oracle and the tree have the same author. What if I misread the RFC in both?* That is the
  weakness of an oracle. The CT reference tree comes from the C++ and Go implementations, so it is
  the independent check.
- *Did you invent test vectors?* No. RFC 6962 prints none. The vectors in `KnownVectorTests` are
  from the CT reference test suites.

**What is the cost of an append and of a proof?**

`MerkleTree` caches every complete subtree hash. An append does amortised constant work, one hash
per carry. A root, inclusion proof or consistency proof for any size up to the current one costs
O(log n) cache lookups plus O(log n) node hashes.

## Concurrency and consistency

**How do you keep leaf indices gap free under parallel submissions?**

One writer. `POST /entries` queues the entry on a bounded `Channel`. A single background loop reads
what is queued (up to 256), gives the items consecutive indices starting at the current tree size,
writes them to SQLite in one transaction, appends them to the tree and signs one head. With one
writer, index assignment is a counter. `Parallel_submissions_get_gap_free_indices_and_valid_receipts`
sends 300 parallel submissions and checks the indices are exactly 0 to 299 and every receipt verifies.

- *Why a channel rather than a lock?* Batching. Under load, many requests share one commit and one
  signature. With a lock every request pays for both.
- *What does the bounded queue do under overload?* Capacity is 10,000. When full, `SubmitAsync`
  waits, so callers see latency, not an error and not unbounded memory.
- *Is the single writer a bottleneck?* Yes, by design. It limits the log to one node. The README
  load figures (from .NET 8, one machine, not rerun on .NET 10) range from 346 to 397
  submissions per second with 32 in flight. I would not call that a benchmark.

**What if the database write fails?**

The transaction rolls back and the tree was never touched, so every request in that batch gets a
503 and the next batch reuses the same indices. Covered by `A_storage_failure_leaves_the_tree_alone_and_the_next_batch_reuses_the_index`
and, at the HTTP level, `Storage_failure_returns_503_problem_and_recovers_on_next_submission`.

**What if the database write succeeds but the tree append fails?**

Then storage and memory disagree. The appender sets a broken flag, fails the batch, completes the
channel and stops the application. A restart rebuilds the tree from the table, so it recovers. The
alternative, carrying on, would hand out indices that are already in the table. Tested by
`Tree_failure_after_commit_stops_application_and_rejects_queued_and_new_entries`.

- *Why write storage first?* The tree can be rebuilt from storage but not the other way round. This
  order can leave extra rows that a restart picks up. It never leaves a signed head for rows that
  do not exist.
- *Cost of that choice?* A submitter in the failed batch gets a 503 although the entry is in the
  log. There is no lookup by document hash, so they cannot retrieve the receipt.

**What happens on shutdown?**

The loop stops taking new entries, then keeps appending what is already queued, within the host
shutdown timeout (30 seconds by default). `docker-compose.yml` sets a 35 second `stop_grace_period`
so Docker does not kill the process first. Anything queued but not committed when time runs out is
lost and its callers get no receipt.

**Are reads safe while a batch is being appended?**

`GET /sth` reads the head with `Volatile.Read`, no lock. Proof endpoints take the same lock the
writer holds while it appends to the tree, so they never see a half-appended batch. The proof
handlers read the tree size once and use it for both the check and the error message, because a
batch can land at any moment.

## Security and threat model

**What attack does this stop?**

Silent edits to history by someone with database access. Edit, delete, insert or reorder an old
entry and the root changes. Then any client that holds an older signed head, or any receipt holder
comparing against it, sees a failed consistency check. `scripts/demo.sh` does exactly that with
`sqlite3` and shows the CLI failing with exit code 1.

**What does it not stop?**

- *A split view:* the operator shows two clients two different consistent histories. Needs
  witnesses or gossip, not built.
- *A client with no saved head:* nothing to compare against.
- *A leaked key:* the holder can sign forged heads. The key is a file with `0600` permissions.
  Production would use a KMS or HSM.
- *A false entry:* the log does not check the content of what it is given.
- *Anyone reaching the API:* there is no authentication. It is meant to sit on localhost or behind
  a proxy.

**Why does the server recompute leaf hashes at startup instead of reading the `leaf_hash` column?**

If it trusted the column, someone could edit `document_hash` in SQLite and leave `leaf_hash` alone,
and the tree would not change, so the edit would be invisible. Recomputing from the entry columns
means any edit to those columns changes the root. `leaf_hash` is kept only so the table is readable
by hand, and a mismatch logs a warning.

- *But the operator can edit the table and restart. Isn't that exactly the attack?* Yes, and the
  restarted log is internally consistent. What exposes it is a client's saved head, which no longer
  matches the new tree. If no one saved a head, the edit is not detected. That is what the demo
  shows and what the README states.

**What does a timestamp in a receipt prove?**

That the log's clock read that time when it signed the head, and the entry was in the tree by then.
It does not prove the document was written then, and it does not prove the log's clock is right.

**How is the signing key protected?**

Written to a sibling temp file with mode `0600`, then published with POSIX `link(2)`, which fails
atomically if the target exists, so two processes starting at once cannot overwrite each other's
key. On load, group and other permissions are removed with a warning. There is no encryption, no
rotation and no HSM support. On Windows no permissions are set.

**Why Ed25519, and why a context string?**

Small keys and signatures, deterministic signing, and no nonce to get wrong. The signed bytes begin
with `deedlog tree head v1` and a NUL, so a signature over a tree head cannot be replayed as a
signature over any other message the key might sign later.

**Any input-handling choices worth mentioning?**

The API requires a JSON `Content-Type` (415 otherwise), caps the body at 256 KiB on both
`Content-Length` and while streaming (413), and returns RFC 7807 Problem Details for 400, 413, 415
and 503. The CLI rejects unknown and repeated options, so a typo such as `--doc` cannot silently skip
the document check. A malformed receipt ends in a normal exit code, not an unhandled exception.

## API and CLI

**What are the endpoints?**

`POST /entries`, `GET /sth`, `GET /public-key`, `GET /proof/inclusion?index=&size=`,
`GET /proof/consistency?from=&to=`. See the README table.

**What do the CLI exit codes mean?**

0 verified, 1 a check failed, 2 bad input (usage, unreadable file, HTTP error, lock timeout). The
split lets a cron job tell "tampering suspected" from "could not run".

**What does `follow` do?**

It is the client monitoring loop, run once. First run: save the log's head. Later runs: fetch the
newest head, and if the tree grew, fetch a consistency proof. Replace the saved head only if the
new one is signed and a provable extension. Otherwise keep the old one and exit 1.

- *What if two runs overlap?* They take turns on `<state>.lock`, waiting up to 60 seconds, so a slow
  run cannot save an older head over a newer one.
- *What if the log legitimately resets?* The client sees a failed check and has to delete its state
  by hand. A reset looks the same as a rewrite, which is the point.

**What happens to tree heads across a restart?**

Tree heads are not persisted. After a restart the server signs a fresh head over the rebuilt tree,
with the same size and root and a new timestamp and signature. Clients keep the heads that matter
and receipts embed theirs.

## Storage and scale

**Why SQLite?**

One table, three statements, no server. It keeps `docker compose up` to a single service. Integrity
does not depend on the database, it depends on the tree and signatures. For production I would put
Postgres behind `ILeafStore`. That is not written and not tested.

**What limits scale?**

One writer on one node, the whole tree in memory (about two 32 byte hashes per leaf plus object
overhead), and a startup that reads every row. Fine for one firm's documents, not for a public log
with very large volume. The next step would be tiled storage, as in Sigsum and newer CT logs.

- *What would you change first to scale it?* Move storage behind `ILeafStore` to Postgres, and
  replace the in-memory tree with tiled storage. The single writer would stay. Witnesses come
  before either if several parties were going to rely on the log.
- *Do you have benchmarks?* No. The load script is a sanity check on one machine, and its numbers
  predate the retarget to .NET 10.

## Process and honesty

**What would you do differently?**

Add witnesses first. It is the largest hole in the trust model, and everything else (tiles, Postgres,
key rotation) improves operations rather than the guarantee. I would also add lookup by document
hash so a submitter who loses a response can recover the receipt.

**What is not verified?**

- `docker compose up` and the container image have not been run where this documentation was
  written, because that machine has no Docker daemon. CI builds the image only.
- The load numbers are from before the .NET 10 retarget.
- Windows and macOS have not been run. Unix-only tests skip themselves on Windows.
- The CI badge points at a GitHub repository that this working copy has no remote for.

**How did you test the API without a real server?**

`WebApplicationFactory<Program>` runs the real pipeline in memory. One test
(`Oversize_chunked_submission_over_kestrel_returns_413_problem`) sends a chunked oversized body over
a real Kestrel listener on loopback, because Kestrel raises its own 413 exception and the handler
catches it. The CLI tests start the real `deedlog` binary and check exit codes, with a stub log for
`follow`.

**Walk me through the demo.**

Submit three documents. Verify one receipt against its file. Check an edited copy of that file and watch
verification fail. Save the tree head with `follow`. Stop the log and change a document hash in SQLite. Restart.
The log recomputes leaf hashes from the entry columns, so the tree changes. Submit a fourth
document. The new head is signed with the real key and has a proof, but the proof does not connect
to the saved root, so `check-consistency` and `follow` both exit 1. The old receipt still verifies,
which is the submitter's evidence of what the log held before the edit.
