# recordprims

Durable records for programs that must outlive their writers.

`recordprims` is a library-first local record store implementing the
[`durable-record/v1`](https://github.com/3leaps/crucible) contract in both
**pure Go (cgo-free)** and **Rust** under one version and one shared conformance
suite. Both implementations maintain full local-filesystem
(`recordprims-fs/v2`) parity — passing all **400/400 `durable-record/v1`
conformance vectors** and opening each other's stores natively without rewriting
indexes.

Unlike ad-hoc JSONL logs or application-specific database schemas, records
written by `recordprims` are meant to remain readable and verifiable by anyone
who reads the contract, without running the originating program.

## Why recordprims

Use `recordprims` as the compact, verifiable system of record beneath your
application, search indexes, or analytical projections when you need:

- **Contract-first longevity:** canonical, digest-addressed JSON record
  envelopes (`durable-record/v1`) with optional content-addressed external
  bodies (`PutBody` / `put_body`).
- **Crash and compliance honesty built into the primitive:**
  - Keyed idempotent writes with typed receipts and `Reconcile` / `reconcile`
    for indeterminate outcomes.
  - Explicit torn-tail refusal (`ErrDamagedTail` / `Error::DamagedTail`) —
    never silent truncation.
  - Structural holds (`Protect` / `protect`) that block serving, export, and
    reuse without deleting bytes; metadata stays readable on disk (authorized
    audit read paths are adopter-built outside the serving interface).
  - Detached cryptographic stream seals (`SealStream` / `seal_stream`) and
    sealed-continuation compaction with predecessor reclamation.
- **Per-operation locking with optimistic concurrency:** store locks are held
  per operation rather than across handle lifetime (default `LockTimeout` /
  `lock_timeout` is zero, failing fast with `ErrLocked` / `Error::Locked`
  unless configured or retried); concurrent handles coordinate revisioned
  updates via CAS (`RevisionConflict`) and inspect via zero-mutation
  `OpenReadOnly` or lockless `OpenSnapshot`.
- **Polyglot interoperability:** a Go writer and a Rust reader (or vice versa)
  operate over the exact same on-disk `recordprims-fs/v2` store, verified by
  bidirectional differential checks (`make crosscheck`).

Common workloads include agent and execution evidence stores, durable ledgers
and accounting journals, governance and compliance records, concurrent local
review/editorial tools, and curated analytics batch manifests. For use-case
details, comparisons against SQLite, raw JSONL, event brokers, and object
storage, and explicit boundaries, see
[docs/why-recordprims.md](docs/why-recordprims.md).

## Implementations and bindings

| Language | Package | Status |
| --- | --- | --- |
| Go | `github.com/3leaps/recordprims` | supported; pure-Go (cgo-free) implementation |
| Rust | `recordprims` (crates.io) | supported; full `recordprims-fs/v2` local-store parity with Go (400/400 `durable-record/v1` vectors, bodies, plain and continuation streams, detached stream seals, compaction with predecessor reclamation, read-only/snapshot opens, `open_or_init`, `list_streams`, `current_prefix` / `verify_prefix` / `verify_stream_prefix`, `read_page`, storage usage, bidirectional Go↔Rust cross-open); `collection` remains Go-only |
| TypeScript | `@3leaps/recordprims` (npm), from the Rust implementation | planned |
| Python | `recordprims` (PyPI), from the Rust implementation | planned |

The Go module is cgo-free and requires **Go 1.26** or newer; the Rust crate's
MSRV is **Rust 1.88**. The language and binding architecture is recorded in
[ADR-0001](docs/decisions/ADR-0001-profile-b-twin-and-bindings.md).

## Status (`0.4.0`)

`0.4.0` adds stream checkpoints to verify continuity across restarts and
handoffs, plus `ReadPage` / `read_page` to catch up on whole atomic journal
groups without mutating a live store. Rust consumers upgrading from `0.3.x`
must adjust output patterns for `#[non_exhaustive]`; future additive output
fields and variants can then ship in `0.4.x` without another source migration.
See the [release notes and migration guide](docs/releases/v0.4.0.md).

What each surface promises:

| Surface | Status |
| --- | --- |
| `durable-record/v1` records written by the Go module and the Rust crate | Conform to `durable-record/v1` as pinned (`3leaps/crucible` `v0.2.25`), and later releases keep reading them. The contract itself is proposed and experimental upstream. |
| Go module (`github.com/3leaps/recordprims`) | Supported. Any breaking API change before 1.0 comes in a new minor release and is listed in the changelog. |
| Rust crate (`recordprims`) | Supported for the local filesystem store (`recordprims-fs/v2`) at full parity with Go (400/400 `durable-record/v1` conformance vectors, bodies, plain and continuation streams, detached seals, compaction, reclamation, read-only/snapshot opens, `open_or_init`, `list_streams`, `current_prefix` / `verify_prefix` / `verify_stream_prefix`, `read_page`); **no collection support**. crates.io availability follows the verified registry publication step for each release. |
| Go `collection` package (`github.com/3leaps/recordprims/collection`) | Experimental, Go only. Implements `record-collection/v0` shape, `AppendCollection`, and serving-mode `Verify` / `VerifyReadOnly` as a cryptographic pin manifest (exact `Pin`s only; supports writable `*Store` and `*ReadOnlyStore` / `OpenSnapshot`); verified `complete_at_write` closure is not offered in this release. May change in a `0.4.x` release while the contract is proposed. |
| Local filesystem store format (`recordprims-fs/v2`) | Later `0.x` releases open stores written by earlier `0.x` releases (`0.1.x`, `0.2.x`, `0.3.x`, `0.4.x`), or a store-format change ships with a documented migration and a changelog entry. |
| Bucket stratum (`internal/stratum/bucketcas`) | Experimental and internal; no public API, not tested against a cloud storage provider. |
| TypeScript and Python bindings | Planned (built on the verified Rust core). |

### Non-claims and boundaries

- **Single-host local filesystem only:** one store is used from one host on a
  local filesystem; no multi-host distributed coordination or cloud/network
  storage backend is claimed.
- **Process-loss durability, not power-loss survival:** an accepted write with a
  receipt survives the writer process being killed (`survives_process_loss`);
  survival of hardware power loss is not claimed.
- **Not a query engine or raw telemetry firehose:** build disposable SQL or
  analytical projections above `recordprims`.
- **No verified at-write collection closure** in `record-collection/v0`.
- **Stateless pull cursor replays from the first entry (no byte-offset seek):**
  each `ReadPage` / `read_page` call replays and validates the stream journal
  from the first entry; `PageLimits` bounds the returned metadata projection
  rather than internal per-call replay work, and individual page split
  boundaries are not a cross-version stability contract.

## Capabilities at a glance (Go and Rust parity)

Both the pure-Go module (`conformance/v1-ledger.json`) and the Rust crate
(`conformance/v1-ledger-rust.json`) pass all 400 vectors of the pinned
`3leaps/crucible` `v0.2.25` contract over the same `recordprims-fs/v2` layout:

- **Store lifecycle & confinement:** verified, root-confined store with
  symlink/permission checks, per-operation advisory store lock, single-step
  `OpenOrInit` / `open_or_init` (`InitializedByOpen` / `initialized_by_open`),
  `Init` / `init`, `Open` / `open`, and `OpenExisting` / `open_existing`.
- **Read-only inspection & discovery:** zero-mutation `OpenReadOnly` /
  `open_read_only` (shared lock: Unix `LOCK_SH` / Windows shared `LockFileEx`;
  `ReadOnlyStore`, `ReadOnlyStream`, Rust `OwnedReadOnlyStream`), lockless
  `OpenSnapshot` / `open_snapshot` for quiescent copies, and `ListStreams` /
  `list_streams`.
- **Streams, revisions, & holds:** plain and continuation streams in
  single-revision or revisioned mode (`OpenStream`, `OpenExistingStream`, Rust
  `OwnedStream`), `Append`, `Retire`, `Protect`, `Reconcile`, `Head`,
  `Revisions`, `Release`, `ReadServed`, `ContinuationState`,
  `EstablishRestrictions`, and `ResolveSourcePin`.
- **Content-addressed bodies:** `PutBody` / `put_body` and `RemoveBody` /
  `remove_body` with designated-stream lifecycle, hold awareness, and removal
  eligibility.
- **Seals, prefixes, cursors, compaction, & footprint:** zero-mutation stream
  prefix capture and verification (`CurrentPrefix`, `VerifyPrefix`,
  `VerifyStreamPrefix`, portable `"v": 1` `StreamPrefix` JSON across live,
  detached-sealed, snapshot, and reclaimed streams), stateless bounded
  whole-group pull cursor (`ReadPage` / `read_page` over `(after, through]` with
  the 12-kind `PageEntryKind` trusted store-reader metadata projection,
  independent `PageLimits` defaults and ceilings, and typed
  `ErrPageLimitExceeded` / `ErrPrefixMismatch` refusals), detached stream seals
  (`SealStream`, `VerifyStreamSeal`), sealed-continuation compaction with
  predecessor reclamation (`SealAndCompactStream`, `ReclaimSealedAncestor`),
  watermarked local stream indexes, and storage accounting (`StorageUsage`).
- **Cross-language verification:** `make crosscheck` executes identical
  operation scripts through Go and Rust, requiring byte-identical journals,
  `heads.idx`/`records.idx` indexes, and bodies (per-store IDs, keys, and keyed
  digests excepted) and verifying bidirectional cross-open without rewriting
  derived indexes.

**Experimental Go-only `collection` package:**
`github.com/3leaps/recordprims/collection` implements the proposed
`record-collection/v0` contract (shape layer, `AppendCollection`, and
serving-mode `Verify` / `VerifyReadOnly` over writable `*Store`,
`*ReadOnlyStore`, and `OpenSnapshot`) for bounded sets and ordered lists of
exact `Pin`s (up to 10,000 direct members; larger groupings compose child
collection pins — see
[docs/collection-of-collections.md](docs/collection-of-collections.md)).

## Documentation and examples

### Guides

- **[Why recordprims](docs/why-recordprims.md)** — five target use cases,
  comparisons with SQLite / JSONL / brokers / object storage, polyglot parity,
  and explicit non-goals.
- **[Using recordprims](docs/using-recordprims.md)** — store opener selection,
  per-operation locking and CAS `RevisionConflict` retries, torn-tail recovery,
  disk-growth compaction, stream prefix capture and verification, and bounded
  pull cursor (`ReadPage`) usage.
- **[Storage strata](docs/storage-strata.md)** — filesystem confinement,
  `OpenOrInit` / `OpenReadOnly` / `OpenSnapshot` guarantees, and internal
  backend contracts.
- **[Collections above 10,000 members](docs/collection-of-collections.md)** —
  composing nested `record-collection/v0` pin manifests in Go.
- **[ADR-0001](docs/decisions/ADR-0001-profile-b-twin-and-bindings.md)** —
  pure-Go + Rust twin design and planned TypeScript/Python bindings.

### Runnable examples

- **Go:** [`examples/project-record-writer`](examples/project-record-writer/)
  records project decisions and updates through the public Go API and reads
  them back as structured data or Markdown. It is a separate module with no
  compatibility promise and is not part of a release.
- **Rust:** [`crates/recordprims/examples/revisioned-cas.rs`](crates/recordprims/examples/revisioned-cas.rs)
  demonstrates `open_or_init`, per-operation locking across two handles,
  `read_served` delivery verification, CAS `RevisionConflict` handling, and
  `open_read_only` + `list_streams` (`cargo run --example revisioned-cas`).

## Releases

Each release has one signed tag, `vX.Y.Z`, as the common source for the Go
module and (starting in `0.1.1`) the `recordprims` Rust crate; crates.io
availability follows the separate verified registry publication step after the
GitHub release is published. See [RELEASE_NOTES.md](RELEASE_NOTES.md) for recent
releases, [CHANGELOG.md](CHANGELOG.md) for the full history, and
[docs/security/README.md](docs/security/README.md) for how to verify a release.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option. See [NOTICE](NOTICE) for project
name and trademark notices.
