# recordprims (Rust)

Durable records for programs that must outlive their writers.

This crate is the Rust implementation of recordprims, a library-first store
for the [`durable-record/v1`](https://github.com/3leaps/crucible) contract:
stable record identity, exact revisions bound to digests, keyed idempotent
writes, typed receipts, and use restrictions (holds) that block serving,
export and reuse while keeping records readable for authorized audit.

The crate implements the full local-filesystem `recordprims-fs/v2` store at
parity with the pure-Go implementation, passing all 400 vectors of the pinned
`durable-record/v1` conformance suite: verified store root, per-operation store
lock, single-step lifecycle (`open_or_init`, `initialized_by_open`), read-only
and snapshot opens (`open_read_only`, `open_snapshot`, `list_streams`,
`ReadOnlyStore`, `ReadOnlyStream`, `OwnedReadOnlyStream`), content-addressed
bodies with designated-stream lifecycle and removal eligibility, plain and
continuation streams (`open`, `open_existing`, `open_stream`,
`open_existing_stream`, borrowed `Stream` and `Arc`-backed `OwnedStream`,
`append`, `retire`, `protect`, `head`, `revisions`, `reconcile`, `release`,
`read_served`), restriction review (`continuation_state`,
`establish_restrictions`), detached stream seals (`seal_stream`,
`verify_stream_seal`), sealed-continuation compaction with predecessor
reclamation (`seal_and_compact_stream`, `reclaim_sealed_ancestor`,
`resolve_source_pin`), and storage usage accounting (`storage_usage`). Stores
written by either implementation open in the other without rewriting indexes.
The experimental `collection` package remains Go-only.

See the repository's [usage and operations guide](https://github.com/3leaps/recordprims/blob/main/docs/using-recordprims.md)
and runnable example (`cargo run --example revisioned-cas`) for single-step
initialization, per-operation locking with optimistic CAS retries, torn-tail
recovery, and disk-growth compaction.

The project home, the Go module, the changelog and the design records are at
<https://github.com/3leaps/recordprims>.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option. See [NOTICE](NOTICE).
