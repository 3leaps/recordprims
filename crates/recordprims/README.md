# recordprims

Durable records for programs that must outlive their writers.

`recordprims` is a library-first local record store implementing the
[`durable-record/v1`](https://github.com/3leaps/crucible) contract in Rust.
Records are stored as canonical, digest-addressed JSON envelopes (with optional
content-addressed external bodies) so they remain readable and verifiable from
the contract alone — without running the originating application.

The Rust crate maintains **full local-filesystem (`recordprims-fs/v2`)
parity** with the pure-Go implementation (`github.com/3leaps/recordprims`): both
implementations pass all **400/400 `durable-record/v1` conformance vectors**
(`3leaps/crucible` `v0.2.25`) and open each other's stores natively without
rewriting derived indexes.

## What you get

- **Single-step lifecycle and zero-mutation inspection:** `open_or_init` (with
  `initialized_by_open` and programmatic `Error::is_option_mismatch`,
  `is_incomplete_init`, and `is_directory_not_empty`), `open_existing`,
  `open_read_only` (shared lock: Unix `LOCK_SH` / Windows shared `LockFileEx`,
  zero writes), lockless `open_snapshot` for quiescent copies, and store-wide
  discovery through `Store::list_streams` and `ReadOnlyStore::list_streams`,
  alongside borrowed and owned stream handles (`Stream`, `OwnedStream`,
  `ReadOnlyStream`, `OwnedReadOnlyStream`).
- **Per-operation locking with optimistic concurrency (CAS):** store locks are
  held only per operation, not across handle lifetime. `lock_timeout` defaults
  to zero (failing fast with `Error::Locked` on contention); set `lock_timeout`
  or retry for concurrent handles, and coordinate `Mode::Revisioned` updates
  via CAS (`WriteOutcome::RevisionConflict` returns the authoritative head
  pin).
- **Crash honesty and reconciliation:** every write carries an idempotency key
  and returns a typed `Receipt`; indeterminate errors check for a recorded
  receipt via `reconcile` (`found` within the idempotency window, or `unknown`
  when unresolved) instead of blind fresh-key retries, and torn journal tails
  fail closed with `Error::DamagedTail` rather than silently truncating.
- **Structural holds (`protect`):** block serving, export, and reuse
  (`read_served` / `release`) without deleting bytes; metadata remains readable
  on disk while authorized audit read paths are left to the adopter.
- **Verify continuity across restarts and handoffs:** capture and verify
  committed stream prefixes without mutating store or index bytes via
  `current_prefix`, `verify_prefix`, and store-level `verify_stream_prefix`.
  Portable `"v": 1` `StreamPrefix` JSON lets Go and Rust readers exchange
  checkpoints across live stores, snapshots, and sealed or reclaimed streams.
- **Catch up incrementally without splitting atomic writes:** `read_page`
  returns whole atomic journal groups in ascending sequence order, with
  `PageLimits` for the metadata projection and typed `Error::PageLimitExceeded`
  and `Error::PrefixMismatch` refusals. Read eligible content through `release`
  or `read_served`, which enforce current holds.
- **Manage long-lived store growth:** use content-addressed bodies (`put_body`
  / `remove_body`), detached stream seals (`seal_stream` /
  `verify_stream_seal`), storage accounting (`storage_usage`), and compaction
  with predecessor reclamation (`seal_and_compact_stream`,
  `reclaim_sealed_ancestor`, and `resolve_source_pin`).

## Upgrading to 0.4.0

Rust output types now carry `#[non_exhaustive]` so future additive fields and
variants can ship in `0.4.x` without another source migration. When upgrading
from `0.3.x`, add `..` to output struct patterns and a `_` wildcard arm to
output enum matches. Caller-constructed inputs and coordinates remain
exhaustive. Build `PageLimits` with `Default` or `PageLimits::new()`, then use
its public fields or `with_max_*` builders. See the
[complete migration inventory](https://github.com/3leaps/recordprims/blob/main/docs/releases/v0.4.0.md#compatibility-and-migration).

## Quick start

```rust,no_run
use std::io::Cursor;
use std::path::Path;

use recordprims::{
    open_or_init, open_read_only, Mode, OpenOrInitOptions, ReadOnlyOptions, Write, WriteOutcome,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Parent directory must already exist (non-symlink) on a local filesystem.
    let store_dir = Path::new("/path/to/app-state/store");

    let store = open_or_init(store_dir, OpenOrInitOptions::default())?;
    let stream = store.open_stream("decisions", Mode::Revisioned, None)?;

    let payload = br#"{"topic":"retention","status":"approved"}"#;
    let (body_ref, lease) = store.put_body(Cursor::new(payload), "application/json")?;

    let record = format!(
        r#"{{"v":1,"stream":"decisions","record_id":"dec-001","revision":1,"payload_contract":"contract: example-decision/v0","body":{{"digest":"{}","length":{},"media_type":"application/json"}},"provenance":{{"actor_kind":"process","actor":"example"}},"classification":{{"retention":"standard","sensitivity":"0-public"}}}}"#,
        body_ref.digest, body_ref.length
    );

    let receipt = stream.append(&Write {
        record: record.into_bytes(),
        idempotency_key: "dec-001-v1".to_owned(),
        lease: Some(lease),
        ..Write::default()
    })?;
    assert_eq!(receipt.outcome, WriteOutcome::Appended);

    // Inspect concurrently without acquiring an exclusive lock.
    let ro = open_read_only(store_dir, ReadOnlyOptions::default())?;
    let streams = ro.list_streams()?;
    println!("streams: {streams:?}");

    ro.close()?;
    store.close()?;
    Ok(())
}
```

For a complete runnable walkthrough covering concurrent handles, `read_served`
delivery verification, CAS `WriteOutcome::RevisionConflict` reload/retry, and
read-only stream discovery, see
[`crates/recordprims/examples/revisioned-cas.rs`](https://github.com/3leaps/recordprims/blob/main/crates/recordprims/examples/revisioned-cas.rs)
(`cargo run --example revisioned-cas` from the repository).

## Polyglot parity (Go and Rust)

Both the pure-Go module and this Rust crate are verified against the same
400-vector `durable-record/v1` conformance suite and a bidirectional
differential check (`make crosscheck`) that requires byte-identical journals,
`heads.idx`/`records.idx` indexes, and bodies (per-store IDs, keys, and keyed
digests excepted) and cross-opening without rewriting indexes. A Rust binary
can read or append to a store created by Go (and vice versa) directly.

## Scope and boundaries

- **MSRV:** Rust 1.88.
- **Single-host local filesystem only:** `recordprims-fs/v2` targets one host on
  a local filesystem; multi-host distributed stores and cloud object backends
  are not claimed.
- **Process-loss durability, not power-loss survival:** accepted receipts
  survive writer process termination (`survives_process_loss`); hardware
  power-loss survival is not claimed.
- **Not a SQL engine or raw telemetry firehose:** build disposable query or
  analytics projections above `recordprims`.
- **Stateless pull cursor replays from the first entry (no byte-offset seek):**
  each `read_page` call replays and validates the stream journal from the first
  entry; `PageLimits` bounds the returned metadata projection rather than
  internal per-call replay work, and individual page split boundaries are not a
  cross-version stability contract.
- **Collections are Go-only:** the experimental `collection` package
  (`record-collection/v0`) is implemented only in the Go module and is not
  included in this crate.

## Documentation

- [Why recordprims](https://github.com/3leaps/recordprims/blob/main/docs/why-recordprims.md) —
  use cases, comparisons with SQLite / JSONL / brokers / object storage, and
  boundaries
- [Using recordprims](https://github.com/3leaps/recordprims/blob/main/docs/using-recordprims.md) —
  store openers, per-operation locking, CAS retries, torn-tail recovery,
  compaction, stream prefix verification, and `read_page` pull cursors
- [Storage strata](https://github.com/3leaps/recordprims/blob/main/docs/storage-strata.md) —
  filesystem confinement, locking, and stratum guarantees
- [Changelog](https://github.com/3leaps/recordprims/blob/main/CHANGELOG.md) and
  [Release verification](https://github.com/3leaps/recordprims/blob/main/docs/security/README.md)

The project home, the Go module, the changelog, and the design records are at
<https://github.com/3leaps/recordprims>.

## License

Licensed under either of
[Apache License, Version 2.0](https://github.com/3leaps/recordprims/blob/main/LICENSE-APACHE)
or
[MIT license](https://github.com/3leaps/recordprims/blob/main/LICENSE-MIT) at
your option. See
[NOTICE](https://github.com/3leaps/recordprims/blob/main/NOTICE).
