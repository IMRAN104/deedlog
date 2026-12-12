# Limitations

This page lists what DeedLog does not do and where it stops being the right tool. The README has a
short version. Items are grouped by kind. Nothing here is hypothetical: each one follows from the
code in this repository.

## What it is not

- **Not a document store.** It keeps a SHA-256, a log timestamp and up to 16 short metadata
  strings per entry. Keeping the document itself is the submitter's job. If the file is lost, the
  receipt proves a hash existed and nothing more.
- **Not a proof of authorship or truth.** The log does not know who submitted an entry. A receipt
  says that someone submitted this hash and metadata. A false document logged today is a perfectly
  valid entry.
- **Not a trusted timestamping authority.** The timestamp is the log operator's own clock reading.
  It is signed, so the operator cannot later claim a different time for that head, but nothing
  independent vouches for it (no RFC 3161 time stamp authority, no external anchoring).
- **Not a public, multi-party system.** There is one operator with one key. There are no witnesses,
  no cosigners and no gossip.
- **Not a database replacement.** The SQLite table is storage for rebuilding the tree. It is not
  designed to be queried by users.

## Trust and security scope

What the design does protect, and for whom:

- A receipt holder can check, offline and with only the log's public key, that the entry in their
  receipt is in a tree head the log signed.
- A client that saved a tree head can detect that a later head is not an extension of it. This
  covers edited, deleted, inserted and reordered entries in the part of the log the saved head
  covers, and also a rolled-back database (a smaller head).

What it does not protect against:

- **Split views.** One operator can show client A one tree and client B another, as long as each
  story stays self-consistent. Consistency proofs only compare a client's head with that same log's
  later heads. Witnesses cross-checking heads would close this. Nothing in the repo implements them.
- **A client that never saved a head.** A first-time client has nothing to compare against. A rewrite
  made before it first looked is invisible to it. Receipts protect what was logged after the holder
  started keeping them, and only for as long as someone actually runs the check.
- **Nobody running the check.** The checks are manual or scripted (`verify`, `check-consistency`,
  `follow`). Nothing runs them for you. A tamper that no one checks for is not caught.
- **A leaked signing key.** Whoever holds the key can sign forged heads. Clients with older heads
  still reject inconsistent ones, but new clients cannot tell. The key is a plain base64 file next
  to the database. It is created with `0600` permissions on Unix and tightened on load if looser.
  On Windows no permission step runs. There is no key rotation, no KMS or HSM support, and no
  passphrase.
- **A client that is given the wrong public key.** The key is a trust anchor supplied out of band.
  `follow` and `verify` take whatever key file the caller points at. The `/public-key` endpoint
  tells you what the server claims, not what is true, so fetch it over a channel you trust.
- **Losing the database.** If the operator loses or rewrites the table, the log cannot recover. It
  makes that visible to clients holding older heads, and does nothing more.
- **An operator who lies at submission time.** The log accepts any valid-looking hash. It cannot
  tell whether the hash is of the real document.
- **Denial of service.** There is no rate limiting. The API caps request bodies at 256 KiB and bounds
  the queue at 10,000 pending submissions, but a client can still fill the log with entries, since
  entries are cheap and permanent.

### API exposure

- No authentication or authorisation. Any caller who can reach the port can submit entries and read
  everything. Bind to localhost or put an authenticated proxy in front.
- No TLS in the app. The Docker image listens on plain HTTP on port 8080, and `docker-compose.yml`
  publishes it on `127.0.0.1:5080` only.
- `AllowedHosts` is `*` in `appsettings.json`.
- No duplicate detection. Submitting the same hash twice creates two leaves.
- Receipts are returned once, in the response to `POST /entries`. The API has no lookup by document
  hash. If the response is lost (client disconnect, or a 503 after the batch was committed), the
  entry may be in the log but the submitter cannot ask for its receipt. They can fetch a proof by
  index only if they know the index.

## Scale

There are no benchmarks of the current build. The load figures in the README are from before the
.NET 10 retarget and are a one-machine script run, not a benchmark. What the code implies:

- **One writer, one node.** All appends go through one loop. The log cannot be horizontally scaled
  or made highly available as it stands. There is no replication.
- **Memory.** The full tree is in memory: about two 32 byte hashes per leaf plus .NET object
  overhead per hash. All leaf hashes are rebuilt from the table at startup, so startup time grows
  with the number of entries. The tree indexes `List<T>` with `int`, so it cannot exceed the `int`
  range of leaves in any case.
- **Startup load.** `LoadAllAsync` reads the whole table into a list before the tree is built.
- **Batch and queue sizes are constants.** 256 per batch, 10,000 in the queue, 256 KiB per body.
  They are not configurable without a code change.
- **Reads share a lock with the writer.** Proof requests and appends take the same lock on the
  tree. It is held only for in-memory work, but it is one lock.
- **SQLite.** One file, one process. Suitable for a single node. No backups, replication or access
  control are built in. A Postgres implementation of `ILeafStore` is the intended swap and is not
  written.
- **Heads are signed at every batch.** One Ed25519 signature per batch, so under light load that is
  one signature per submission.

## Correctness and robustness limits

- **Crash windows.** If the process stops after the SQLite commit and before the response, the entry
  is logged and the submitter has no receipt. On restart a fresh head is signed for the rebuilt
  tree.
- **Tree failure after commit.** The log stops itself and relies on a restart. During that window
  `POST /entries` returns 503.
- **Shutdown drain is time-limited.** Queued entries are appended during host shutdown, within the
  host shutdown timeout (30 seconds by default, with a 35 second compose
  `stop_grace_period`). A kill signal or a longer backlog can lose queued, not yet committed,
  entries. Their callers do not receive receipts.
- **Local state file for `follow`.** It is replaced by rename and is not fsynced against power
  loss. The lock file serialises runs on one machine only. It does not coordinate runs on different
  machines sharing a network file system, and no test covers that.
- **Leaf format is version 0.** Changing the layout invalidates every existing leaf hash, so any
  change needs a new version byte and a verifier that knows both.
- **Metadata limits count UTF-16 code units.** The cap of 1024 for a value and 64 for a key is
  counted in .NET `string.Length`, not in bytes or Unicode scalar values, while the hash covers
  UTF-8 bytes.
- **Time.** Tree head and entry timestamps are Unix milliseconds from the host clock. A clock that
  moves backwards produces a head with an earlier timestamp than a previous one. Nothing in the code
  checks for that, and clients do not compare timestamps between heads.

## Verification status of this repository

What has been run and what has not, as of the commit that added this page:

| Item | Status |
|---|---|
| Unit and integration tests (`dotnet test`) | Run on Linux with the .NET 10 SDK. See the README for the counts. The run used for this documentation had `DOTNET_SYSTEM_NET_DISABLEIPV6=1` set because of the sandbox's network setup. It was not run without it there. |
| `dotnet format --verify-no-changes` | Run on Linux. Also a step in CI. |
| `scripts/demo.sh` | Run on Linux. Also a step in CI. |
| `scripts/load.sh` | Numbers in the README are from .NET 8 before the retarget to .NET 10. Not rerun since. |
| `docker compose up` and the Docker image | Not run in the environment this documentation was written in, because there is no Docker daemon there. CI runs `docker build .` but never starts the container. |
| Windows and macOS | Not run. The Unix-only tests are skipped on Windows by `UnixOnlyFactAttribute`. |
| CI on GitHub | This working copy has no remote configured. The README badge points at `IMRAN104/deedlog`, and the workflow has not been observed running from here. |
| Postgres store, witnesses, tiled storage, key rotation | Not built. |
