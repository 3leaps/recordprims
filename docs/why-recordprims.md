# Why recordprims

Use cases, architecture fit, and explicit boundaries for embedding `recordprims`
as a durable local system of record.

Most applications start storing durable state in one of two ways: an embedded
SQL database whose schema evolves alongside the application, or ad-hoc JSONL
files whose crash, locking, and retention rules are reinvented per project. Both
work until records must outlive the application that wrote them, survive a
crashed writer without silent truncation, or obey legal and privacy holds that
block reuse and export without erasing audit history.

`recordprims` is a library-first record store built for that boundary. It
implements the [`durable-record/v1`](https://github.com/3leaps/crucible)
contract in both pure Go and Rust over a shared local-filesystem layout
(`recordprims-fs/v2`).

## What makes recordprims different

### 1. Contract-first longevity

Records are stored as canonical, digest-addressed JSON envelopes and optional
content-addressed external bodies governed by the pinned `durable-record/v1`
specification. A reader or auditor inspecting the store later does not need to
run your application binary to parse, verify, or check the integrity of the
envelope, revision chain, holds, and seals; the contract alone defines those
rules (application context is still needed to interpret your own domain
payloads).

### 2. Crash and compliance honesty built into the primitive

Instead of bolting idempotency, retention, and holds onto application code:

- **Keyed idempotent writes with typed receipts and reconciliation:** every
  write carries an idempotency key and returns a typed receipt (`Appended`,
  `Revised`, `RevisionConflict`, `IdempotencyConflict`, and so on). If a writer
  is interrupted and receives an indeterminate error, `Reconcile` / `reconcile`
  checks for a matching `found` receipt within the idempotency window, or
  explicitly reports `unknown` (leaving the outcome unresolved rather than
  authorizing a blind fresh-key retry).
- **Explicit torn-tail refusal:** a damaged journal tail is never silently
  truncated or auto-repaired; opens fail closed with `ErrDamagedTail` /
  `Error::DamagedTail` naming the exact last valid cut offset for operator
  recovery.
- **Structural use restrictions (holds):** `Protect` / `protect` places holds
  that block serving, export, and reuse (`ReadServed` / `Release`) without
  deleting bytes; record metadata and preserved bytes remain on disk so
  adopters can build their own authorized audit read path and access policy
  outside the serving interface.
- **Detached cryptographic stream seals and compaction:** `SealStream` /
  `seal_stream` produces a detached verifiable seal over a stream cut;
  `SealAndCompactStream` / `seal_and_compact_stream` creates a sealed
  continuation retaining selected revisions with `imported_from` provenance,
  letting you reclaim predecessor journals and unreferenced external bodies
  without breaking historical pin resolution (`ResolveSourcePin`).

### 3. Per-operation locking with optimistic concurrency

Store locking is acquired per operation — exclusive (`LOCK_EX` / exclusive
`LockFileEx`) on a writable `Store` (for both reads and writes), shared
(`LOCK_SH` / shared `LockFileEx`) on `OpenReadOnly` / `open_read_only` — and
released before each call returns. `LockTimeout` / `lock_timeout` defaults to
zero (failing fast with `ErrLocked` / `Error::Locked`), so concurrent handles
on the same host set a `LockTimeout` or retry on contention, coordinate updates
on revisioned records through compare-and-swap (`RevisionConflict` +
reload/retry), and use `OpenReadOnly` or lockless `OpenSnapshot` /
`open_snapshot` for inspection.

## Five workloads where recordprims fits

### 1. Agent and execution evidence stores

Automated agents, build runners, and evaluation harnesses produce run logs,
provenance receipts, and large tool or artifact outputs that must remain
verifiable after the run completes. Store structured execution envelopes in
append-only streams, deduplicate large artifacts as content-addressed external
bodies (`PutBody` / `put_body`), and verify that a stream still matches a
checkpoint after a restart or handoff (`CurrentPrefix` / `VerifyPrefix` /
`VerifyStreamPrefix`). Catch up on whole atomic journal groups with `ReadPage`
/ `read_page` through `OpenReadOnly` for a live store or `OpenSnapshot` for a
quiescent copy. These reads do not mutate the store; live read-only calls hold
a shared lock for the full replay, so they can delay writers.

### 2. Durable ledgers and accounting journals

Financial, usage, or entitlement journals benefit from single-revision streams
(`ModeSingleRevision` / `Mode::SingleRevision`) where records are never
overwritten in place. Keyed idempotent writes guard against duplicate postings
under the same key within the idempotency window, and `Reconcile` surfaces a
`found` receipt when provable or `unknown` when unresolved so callers avoid
blind fresh-key retries across crashes; detached stream seals anchor period
closes, and sealed-continuation compaction reclaims old segments on retention
schedules while keeping the seal and provenance chain intact.

### 3. Governance, decision, and compliance records

Architecture decisions, policy approvals, incident timelines, and regulated
datasets often require holds that stop downstream serving, export, or reuse
without destroying evidence. `recordprims` enforces those holds at the storage
primitive itself — `ReadServed` refuses to deliver held bytes as a single opaque
`not_served` outcome, while preserving bytes and metadata on disk so adopters
can implement their own authorized audit access outside the serving path.

### 4. Interactive review and local editorial workflows

Local tools where multiple processes or UI panes edit structured documents
benefit from `ModeRevisioned` / `Mode::Revisioned` streams with external JSON
bodies. Concurrent handles detect stale writes determinately via
`RevisionConflict` (with the authoritative head pin returned in the receipt),
reload through `ReadServed`, merge, and retry — with explicit torn-tail recovery
and compaction available for long-running sessions.

### 5. Curated analytics and telemetry batch manifests

Rather than ingesting raw high-frequency telemetry directly, use `recordprims`
to record curated batch manifests that pin immutable data segments (as external
bodies or digest references) alongside provenance, lineage, and compliance
holds. Query engines, DuckDB/SQLite caches, and analytical projections sit
cleanly above the store and can be rebuilt from the durable records at any time.

## How recordprims compares with adjacent tools

`recordprims` is rarely a replacement for a query engine or distributed message
broker. It is designed to sit **underneath** derived projections as the small,
verifiable local system of record.

| Need / trade-off | `recordprims` | SQLite / embedded SQL | Raw JSONL / NDJSON files | Event brokers (Kafka, NATS, etc.) | Object storage (S3, GCS, etc.) |
| --- | --- | --- | --- | --- | --- |
| **Primary role** | Contract-first local system of record with receipts, holds, seals, and compaction | General-purpose local relational database and query engine | Lightweight ad-hoc log or export format | Distributed event transport and fan-out | Durable multi-host blob storage |
| **Durability boundary** | Process-loss durability (`survives_process_loss`); power-loss survival is **not** claimed | Power-loss ACID durability in `FULL` (the default) or `EXTRA` synchronous modes on suitable hardware | Depends entirely on caller `fsync` and atomic rename discipline | Broker replication and disk-flush policy | Provider-managed multi-AZ durability |
| **Readable without the app** | Envelope, revisions, holds, and seals are contract-defined (`durable-record/v1`); domain payload schemas still need app context | Table schema and SQLite format are self-describing, while domain rules and payload semantics need app context | Partially — ad-hoc format; no standard revision, hold, or receipt rules | Broker-managed retention; payloads and domain semantics are app-defined | Blobs only; no built-in revision, idempotency, or hold semantics |
| **Idempotency & crash reconciliation** | Built in (keyed writes, typed receipts, `Reconcile` with `found`/`unknown`, explicit `ErrDamagedTail`) | Transactions are ACID; idempotency keys, receipts, and holds are app-built | Must be hand-built; torn tails often ignored or silently truncated | Modern brokers offer idempotent/transactional producers, but as distributed transport rather than a local revisioned record store | Conditional puts exist, but journal/reconciliation protocol is app-built |
| **Holds & evidence preservation** | Built in (`Protect` blocks serve/export/reuse without deleting bytes; metadata stays readable; audit read path is adopter-built) | Application-enforced | Application-enforced | Application-enforced | Retention locks exist per object, not per-record serve/hold semantics |
| **Ad-hoc SQL queries / joins** | No — build disposable projections above `recordprims` | Yes — SQLite's core strength | No | No | No |
| **Best combination** | Authoritative durable history | Disposable query/search index projected from `recordprims` | Export/interchange artifact | Transport feeding curated writes into `recordprims` | Future remote stratum / archive target for sealed cuts |

## One contract, two languages, 400/400 shared vectors

`recordprims` is developed as two native implementations under one contract, one
version, and one conformance suite:

- **Pure Go** (`github.com/3leaps/recordprims`, cgo-free, Go 1.26+)
- **Rust** (`recordprims` crate, MSRV Rust 1.88)

Both trees implement the full `recordprims-fs/v2` local-filesystem store at
parity and pass all **400/400 vectors** of the pinned `durable-record/v1`
contract (`3leaps/crucible` `v0.2.25`, recorded in `conformance/v1-ledger.json`
and `conformance/v1-ledger-rust.json`). Neither implementation is treated as the
sole reference: a bidirectional differential suite (`make crosscheck`) runs the
same operations through Go and Rust, verifies byte-identical journals,
`heads.idx`/`records.idx` indexes, and bodies (with per-store IDs, keys, and
keyed digests excepted), and confirms that each implementation opens and
operates on stores written by the other without rewriting derived indexes.

In practice, a Go service can write a store while a Rust CLI or verifier
inspects it read-only (or vice versa) with zero translation layer. The verified
Rust core also provides the foundation for planned TypeScript (`napi-rs`) and
Python (`PyO3`) bindings (see
[ADR-0001](decisions/ADR-0001-profile-b-twin-and-bindings.md)).

## Where `record-collection/v0` fits (experimental, Go-only)

The Go module includes an experimental `collection` package
(`github.com/3leaps/recordprims/collection`) implementing the proposed
`record-collection/v0` contract. Think of a collection as a **cryptographic pin
manifest**: a regular `durable-record/v1` record whose payload names a bounded
unordered `set` or ordered `list` (up to `collection.MaxMembers` = 10,000 direct
members) of exact `recordprims.Pin` values.

Important scope boundaries to know before adopting `collection`:

- **Exact pins only:** members carry a `Pin` and nothing else — no per-member
  metadata, tags, or annotations. Larger groupings compose child collection pins
  in a parent collection (see
  [docs/collection-of-collections.md](collection-of-collections.md)).
- **Go-only today:** the Rust crate does not implement collections. In Go,
  `collection.AppendCollection` writes through a writable `*recordprims.Stream`,
  while serving-mode verification supports both writable stores
  (`collection.Verify`) and read-only or snapshot handles
  (`collection.VerifyReadOnly` with `collection.ExistingReadOnlyStreams`).
- **No verified `complete_at_write` closure yet:** `AppendCollection` refuses a
  `complete_at_write` claim before publishing, and `Verify` / `VerifyReadOnly`
  perform a current serving-mode check reporting `closure_unproven` on
  historical claims.

## Boundaries and non-goals

Being explicit about what `recordprims` does **not** claim is part of the
contract:

- **Single-host local filesystem only:** `recordprims-fs/v2` is built for one
  host on a local filesystem. Multi-host distributed coordination and cloud
  object storage backends are not claimed (`internal/stratum/bucketcas` is
  internal, experimental, and untested against live cloud providers).
- **Not a raw telemetry firehose or SQL engine:** `recordprims` optimizes for
  explicit durability, canonical verification, and hold enforcement per write —
  not million-events-per-second ingestion or ad-hoc analytical queries. Put
  streaming ingestion buffers and SQL/search projections above the store.
- **Process-loss durability, not power-loss survival:** the declared failure
  model is `survives_process_loss` — an accepted write with a receipt survives
  the writer process being killed. Hardware power-loss survival is not claimed.
- **Stateless pull cursor replays from the first entry (no byte-offset seek):**
  `ReadPage` / `read_page` paginates whole atomic groups over `(after, through]`
  for trusted store-reader catch-up, and each `ReadPage` call replays and
  validates the journal from the first entry rather than seeking by file byte
  offset (`PageLimits` bounds the returned metadata projection rather than
  internal replay work). Applications needing frequent polling should account
  for full-stream replay cost when sizing streams and compaction cuts.

## Next steps

- Ready to embed `recordprims`? Start with the operational patterns in
  [docs/using-recordprims.md](using-recordprims.md).
- Need the exact filesystem confinement, locking, and stratum guarantees? Read
  [docs/storage-strata.md](storage-strata.md).
- Working with large Go collections? Read
  [docs/collection-of-collections.md](collection-of-collections.md).
- Want runnable code? See the Rust CAS example in
  [`crates/recordprims/examples/revisioned-cas.rs`](../crates/recordprims/examples/revisioned-cas.rs)
  and the Go example in
  [`examples/project-record-writer`](../examples/project-record-writer/).
