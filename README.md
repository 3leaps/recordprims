# recordprims

Durable records for programs that must outlive their writers.

recordprims is a library-first store that implements the
[`durable-record/v1`](https://github.com/3leaps/crucible) contract: stable
record identity, exact revisions bound to digests, keyed idempotent writes,
typed receipts, and use restrictions (holds) that block serving, export and
reuse while keeping records readable for authorized audit. The records it
writes are meant to stay readable by anyone who reads the contract, without
reading the program.

There are two implementations, in pure Go and Rust, under one contract, one
version and one shared conformance suite. Both trees implement the full local
filesystem (`recordprims-fs/v2`) store at parity; the experimental `collection`
package is Go-only. The first stratum is the local filesystem.

## Implementations and bindings

| Language | Package | Status |
| --- | --- | --- |
| Go | `github.com/3leaps/recordprims` | supported; pure-Go implementation |
| Rust | `recordprims` (crates.io) | supported; full local-store parity with Go (400/400 `durable-record/v1` vectors, bodies, plain and continuation streams, detached stream seals, compaction with predecessor reclamation, read-only/snapshot opens, `open_or_init`, `list_streams`, storage usage, bidirectional Go↔Rust cross-open); `collection` remains Go-only |
| TypeScript | `@3leaps/recordprims` (npm), from the Rust implementation | planned |
| Python | `recordprims` (PyPI), from the Rust implementation | planned |

The Go module is cgo-free and needs Go 1.26 or newer; the Rust crate's MSRV is
Rust 1.88. The language and binding plan is recorded in
[ADR-0001](docs/decisions/ADR-0001-profile-b-twin-and-bindings.md).

## Status

0.3.0. What each surface promises:

| Surface | Status |
| --- | --- |
| `durable-record/v1` records written by the Go module and the Rust crate | Conform to `durable-record/v1` as pinned, and later releases keep reading them. The contract itself is proposed and experimental upstream. |
| Go module | Supported. Any breaking API change before 1.0 comes in a new minor release and is listed in the changelog. |
| Go `collection` package (`github.com/3leaps/recordprims/collection`) | Experimental, Go only. Implements `record-collection/v0` shape, `AppendCollection`, and serving-mode `Verify`; verified `complete_at_write` closure is not offered in this release. May change in a 0.3.x release while the contract is proposed. |
| Local filesystem store format (`recordprims-fs/v2`) | Later 0.x releases open a store written by 0.1.x or 0.2.x, or a store-format change ships with a documented migration and a changelog entry. |
| Rust crate | Supported for the local filesystem store (`recordprims-fs/v2`) at full parity with Go (400/400 `durable-record/v1` conformance vectors, bodies, plain and continuation streams, detached seals, compaction, reclamation, read-only/snapshot opens, `open_or_init`, `list_streams`); **no collection support**. crates.io availability follows the verified registry publication step for each release. |
| Bucket stratum (`internal/stratum/bucketcas`) | Experimental and internal; no public API, not tested against a cloud storage provider. |
| TypeScript and Python bindings | Planned. |

Not claimed: use of one store from more than one host, network or cloud
storage, survival of power loss, or verified at-write collection closure.

The Go module implements the `durable-record/v1` store (`recordprims-fs/v2`),
passing all 400 vectors of the pinned `3leaps/crucible` `v0.2.16` contract: a
verified, confined store root, the per-operation store lock, single-step
`OpenOrInit`, read-only and snapshot opens (`OpenReadOnly`, `OpenSnapshot`,
`ListStreams`), content-addressed bodies with designated-stream lifecycle and
removal eligibility, streams (`OpenExisting`, `OpenStream`,
`OpenExistingStream`, `Append`, `Retire`, `Protect`, `Reconcile`, `Head`,
`Revisions`, `Release`, `ReadServed`), continuations, detached stream seals,
sealed-continuation compaction with predecessor reclamation, and watermarked
local stream indexes.

The Rust crate implements the same `recordprims-fs/v2` local-filesystem store
at parity with Go, passing all 400 vectors of the pinned `3leaps/crucible`
`v0.2.16` contract in its own ledger (`conformance/v1-ledger-rust.json`):
verified store root, per-operation store lock, single-step `open_or_init`,
read-only and snapshot opens (`open_read_only`, `open_snapshot`, `list_streams`,
`ReadOnlyStore`, `ReadOnlyStream`, `OwnedReadOnlyStream`), content-addressed
bodies, plain and continuation streams (`open`, `open_existing`, `open_stream`,
`open_existing_stream`, `OwnedStream`, `append`, `retire`, `protect`, `head`,
`revisions`, `reconcile`, `release`, `read_served`, `continuation_state`,
`establish_restrictions`, `resolve_source_pin`), detached stream seals
(`seal_stream`, `verify_stream_seal`), sealed-continuation compaction with
predecessor reclamation (`seal_and_compact_stream`, `reclaim_sealed_ancestor`),
and storage usage (`storage_usage`). A differential check (`make crosscheck`)
runs the same operations through both implementations and requires identical
bytes, and each opens stores the other wrote without rewriting indexes. The
TypeScript and Python bindings come in later releases.

The Go module also includes the experimental `collection` package
(`github.com/3leaps/recordprims/collection`) implementing the proposed
`record-collection/v0` contract (shape layer, `AppendCollection`, and
serving-mode `Verify`). Groupings above the 10,000-member contract bound
compose exact pins of child collection records; see
[docs/collection-of-collections.md](docs/collection-of-collections.md). The
Rust crate does not implement collections.

For everyday store lifecycle, per-operation locking, optimistic CAS conflict
handling, torn-tail recovery, and disk-growth compaction patterns, see
[docs/using-recordprims.md](docs/using-recordprims.md). Storage backends sit
behind an internal seam; the guarantees a backend must provide are described in
[docs/storage-strata.md](docs/storage-strata.md).

## Examples

- **Go:** [`examples/project-record-writer`](examples/project-record-writer/)
  records project decisions and updates through the public Go API and reads
  them back as structured data or Markdown. It is a separate module with no
  compatibility promise, and is not part of a release.
- **Rust:** [`crates/recordprims/examples/revisioned-cas.rs`](crates/recordprims/examples/revisioned-cas.rs)
  demonstrates `open_or_init`, per-operation locking across two handles,
  `read_served` delivery verification, CAS `RevisionConflict` handling, and
  `open_read_only` + `list_streams` (`cargo run --example revisioned-cas`).

## Releases

Each release has one signed tag, `vX.Y.Z`, as the common source for the Go
module and (starting in `0.1.1`) the `recordprims` Rust crate; crates.io
availability follows the separate verified registry publication step after the
GitHub release is published. See [RELEASE_NOTES.md](RELEASE_NOTES.md) for recent releases,
[CHANGELOG.md](CHANGELOG.md) for the full history, and
[docs/security/README.md](docs/security/README.md) for how to verify a release.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option. See [NOTICE](NOTICE) for project
name and trademark notices.
