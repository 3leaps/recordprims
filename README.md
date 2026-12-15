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
version and one shared conformance suite. The Go module is the supported
implementation; the Rust crate is a preview. The first stratum is the local
filesystem.

## Implementations and bindings

| Language | Package | Status |
| --- | --- | --- |
| Go | `github.com/3leaps/recordprims` | supported; the first implementation |
| Rust | `recordprims` (crates.io) | preview; packaged for crates.io publication from the release tag: store root, lock, bodies and plain streams (open, open_existing, open_stream, open_existing_stream, owned stream handles, append, retire, protect, head, revisions, reconcile, release, read_served); continuations and compaction to follow |
| TypeScript | `@3leaps/recordprims` (npm), from the Rust implementation | planned |
| Python | `recordprims` (PyPI), from the Rust implementation | planned |

The Go module is cgo-free and needs Go 1.26 or newer; the Rust crate's MSRV is
Rust 1.88. The language and binding plan is recorded in
[ADR-0001](docs/decisions/ADR-0001-profile-b-twin-and-bindings.md).

## Status

0.2.0. What each surface promises:

| Surface | Status |
| --- | --- |
| `durable-record/v1` records written by the Go module and the Rust crate | Conform to `durable-record/v1` as pinned, and later releases keep reading them. The contract itself is proposed and experimental upstream. |
| Go module | Supported. Any breaking API change before 1.0 comes in a new minor release and is listed in the changelog. |
| Go `collection` package (`github.com/3leaps/recordprims/collection`) | Experimental, Go only. Implements `record-collection/v0` shape, `AppendCollection`, and serving-mode `Verify`; verified `complete_at_write` closure is not offered in this release. May change in a 0.2.x release while the contract is proposed. |
| Local filesystem store format (`recordprims-fs/v2`) | Later 0.x releases open a store written by 0.1.x, or a store-format change ships with a documented migration and a changelog entry. |
| Rust crate | Preview. Plain streams only; **no collection support**. crates.io availability follows the verified registry publication step for each release. |
| Bucket stratum (`internal/stratum/bucketcas`) | Experimental and internal; no public API, not tested against a cloud storage provider. |
| TypeScript and Python bindings | Planned. |

Not claimed: use of one store from more than one host, network or cloud
storage, survival of power loss, or verified at-write collection closure.

The Go module implements the `durable-record/v1` store (`recordprims-fs/v2`),
passing all 400 vectors of the pinned `3leaps/crucible` `v0.2.16` contract: a
verified, confined store root, the store lock, content-addressed bodies with
designated-stream lifecycle and removal eligibility, streams (`OpenExisting`,
`OpenStream`, `OpenExistingStream`, `Append`, `Retire`, `Protect`, `Reconcile`,
`Head`, `Revisions`, `Release`, `ReadServed`),
continuations, detached stream seals, sealed-continuation compaction with
predecessor reclamation, and watermarked local stream indexes.

The Rust crate implements the verified store root, the store lock,
content-addressed bodies and plain streams (`open`, `open_existing`,
`open_stream`, `open_existing_stream`, `OwnedStream`, `append`, `retire`,
`protect`, `head`, `revisions`, `reconcile`, `release`, `read_served`). It runs
the `durable-record/v1`
vectors with its own ledger. A differential check runs the same operations
through both implementations and requires identical bytes, and each opens
stores the other wrote. Rust continuations and compaction, and the TypeScript
and Python bindings, come in later releases.

The Go module also includes the experimental `collection` package
(`github.com/3leaps/recordprims/collection`) implementing the proposed
`record-collection/v0` contract (shape layer, `AppendCollection`, and
serving-mode `Verify`). Groupings above the 10,000-member contract bound
compose exact pins of child collection records; see
[docs/collection-of-collections.md](docs/collection-of-collections.md). The
Rust crate does not implement collections.

Storage backends sit behind an internal seam; the guarantees a backend must
provide are described in [docs/storage-strata.md](docs/storage-strata.md).

## Example: record a project decision or update

[`examples/project-record-writer`](examples/project-record-writer/) records
project decisions and updates through the public Go API and reads them back as
structured data or Markdown. It is a separate module with no compatibility
promise, and is not part of a release.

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
