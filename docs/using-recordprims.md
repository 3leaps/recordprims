# Using recordprims

This guide covers the everyday lifecycle, concurrency, recovery, and compaction
patterns for applications embedding the pure-Go module
(`github.com/3leaps/recordprims`) or the Rust crate (`recordprims`) over a local
`recordprims-fs/v2` store.

- Looking for architectural fit, target use cases, and comparisons against
  SQLite, JSONL, or brokers? See [docs/why-recordprims.md](why-recordprims.md).
- Need the underlying filesystem confinement, lock model, and backend
  guarantees? See [docs/storage-strata.md](storage-strata.md).
- Grouping more than 10,000 members with the experimental Go `collection`
  package? See [docs/collection-of-collections.md](collection-of-collections.md).

## 1. Choosing a store opener

Both Go and Rust expose the same six store entrypoints so each caller can state
whether it expects to create, mutate, or inspect a store:

| Need | Go | Rust | Creates store? | Lock acquired |
| --- | --- | --- | --- | --- |
| Create a new store in an existing empty directory | `Init` | `init` | Yes (fails if non-empty) | Exclusive (`LOCK_EX`) during init |
| Open or initialize in one race-free step (most apps) | `OpenOrInit` | `open_or_init` | Creates leaf dir if absent, or initializes empty dir | Exclusive (`LOCK_EX`) during init/open |
| Open a store (auto-initializes an empty existing dir) | `Open` | `open` | Initializes empty dir; fails if dir absent | Exclusive (`LOCK_EX`) per op |
| Open only an already-initialized store (require existing history) | `OpenExisting` | `open_existing` | Never (`ErrStoreNotFound` / `Error::StoreNotFound`) | Exclusive (`LOCK_EX`) per op |
| Inspect a live store concurrently with zero mutations | `OpenReadOnly` | `open_read_only` | Never | Shared (`LOCK_SH`) per op |
| Inspect a frozen copy or backup without OS locking | `OpenSnapshot` | `open_snapshot` | Never | None (caller guarantees quiescence) |

Use `ListStreams` / `list_streams` on either a `Store` or `ReadOnlyStore` to
discover existing streams (`ID`, `Mode`, `Sealed`, `Reclaimed`) without opening
each stream ahead of time.

### `OpenOrInit` / `open_or_init` notes

- Creates **at most the single leaf directory** under an existing, non-symlink
  parent directory (never `mkdir -p` / `create_dir_all`), with owner-only
  permissions (`0700` on Unix; protected inheritable owner-only DACL on
  Windows).
- Reports `Store.InitializedByOpen()` / `Store::initialized_by_open()` so
  callers can distinguish first-time initialization from opening an existing
  store.
- Distinguishes an incomplete prior initialization
  (`errors.Is(err, ErrIncompleteInit)` / `err.is_incomplete_init()`) from a
  foreign non-empty directory (`errors.Is(err, ErrDirectoryNotEmpty)` /
  `err.is_directory_not_empty()`).

### Choosing a stream mode and read pattern

Each stream operates in one fixed mode:

- **Single-revision (`ModeSingleRevision` / `Mode::SingleRevision`):** each
  `record_id` can be written once and never superseded. Use this for immutable
  ledger entries, run logs, provenance receipts, and period events.
- **Revisioned (`ModeRevisioned` / `Mode::Revisioned`):** each `record_id`
  advances through an explicit chain of revisions linked by `supersedes` and
  guarded by compare-and-swap. Use this for evolving documents, policies, or
  manifests.

For reads, use `Head`, `Revisions`, and `ReadServed` when you know the
`record_id` or `Pin`, or `Release` when exporting or processing a stream under
explicit use-purpose rules (`serve`, `export`, `reuse`). Note that
`recordprims` does not yet offer cursor- or offset-based incremental stream
tailing.

## 2. Per-operation locking and optimistic concurrency (CAS)

**Store locking is per operation, not held for the lifetime of an open `Store`
handle.** Multiple handles in the same process or across processes on the same
host can keep a `Store` open simultaneously; each store or stream operation
acquires the advisory store lock (exclusive for write operations, shared for
`ReadOnlyStore`), performs its durable work, and releases the lock before
returning.

For mutable revisioned records (`ModeRevisioned` / `Mode::Revisioned`),
coordinate concurrent writers with compare-and-swap (CAS):

1. Read the current head with `Stream.Head(recordID)` / `stream.head(record_id)`.
2. Read the record (and its external body, if any) through `Stream.ReadServed` /
   `stream.read_served` with `ClosureFullContent` / `UseClosure::FullContent`.
   Check **both** served outcome (`ServedReadServed` /
   `ServedReadOutcome::Served`) and complete delivery (`ReleaseReleased` /
   `ReleaseOutcome::Released` with `FramesCompleted == Frames` /
   `frames_completed == frames`) before trusting the delivered bytes.
3. Build the next revision with `"revision": prev.revision + 1` and
   `"supersedes": {"revision": prev.revision, "digest": prev.digest}` and call
   `Append` / `append` with a fresh `idempotency_key`.
4. If the receipt reports `OutcomeRevisionConflict` /
   `WriteOutcome::RevisionConflict` (`revision_conflict`), another writer
   advanced the head between steps 1 and 3. The receipt's `Current` /
   `receipt.current` names the authoritative head pin. Reload through
   `ReadServed` / `read_served`, merge or re-apply your edit against the new
   head, and retry with a new idempotency key.

### Handling indeterminate errors

If an operation returns an indeterminate error (`IsIndeterminate(err)` /
`err.is_indeterminate()`), durable state may or may not have changed. Do not
blindly submit a new idempotency key; call `Stream.Reconcile(key, attemptedAt)`
/ `stream.reconcile(key, attempted_at)` to check whether a receipt for that key
is recorded within the idempotency window:

- **`result == "found"`:** returns the matching receipt and confirms the
  original write's outcome.
- **`result == "unknown"`** (for example, `reason == "coverage_unprovable"` or
  an attempt outside the idempotency window): leaves the outcome **unresolved**.
  An `unknown` result does not prove the write failed and does not authorize
  retrying with a fresh idempotency key; inspect domain state (`Head` /
  `Revisions`) or escalate to operator review before issuing a new key.

See the runnable examples:

- Rust: [crates/recordprims/examples/revisioned-cas.rs](../crates/recordprims/examples/revisioned-cas.rs) (`cargo run --example revisioned-cas`)
- Go: [examples/project-record-writer](../examples/project-record-writer/)

## 3. Recovering a torn journal tail

`recordprims` intentionally **never** auto-truncates or auto-repairs a damaged
stream journal. If a process crash or abrupt termination leaves an incomplete
final NDJSON line or an incomplete multi-entry atomic group, subsequent opens or
operations on that stream fail determinately with:

- Go: `*ErrDamagedTail` (`Kind`, `LastCutSeq`, `LastCutOffset`, `DamagedBytesCount`)
- Rust: `Error::DamagedTail { kind, last_cut_seq, last_cut_offset, damaged_bytes_count }`

### Operator recovery procedure

1. **Quiesce writers** so no process holds or contends on the store lock.
2. **Identify and verify the stream journal.** Each stream directory lives at
   `streams/<stream-hash>/`, where `<stream-hash>` is the first 16 bytes of
   SHA-256 of the UTF-8 stream ID encoded as 32 lowercase hex characters (for
   example, `printf '%s' '<stream-id>' | shasum -a 256 | cut -c1-32` on macOS
   or `sha256sum` on Linux). Before copying or truncating, verify that
   `streams/<stream-hash>/journal.ndjson` starts with a `stream_opened` header
   naming `"stream":"<stream-id>"` and that its current byte length matches
   `last_cut_offset + damaged_bytes_count`.
3. **Preserve evidence** by copying `streams/<stream-hash>/journal.ndjson` to a
   quarantine location outside the store directory.
4. **Truncate the journal** `streams/<stream-hash>/journal.ndjson` to **exactly
   `last_cut_offset` bytes**, then `fsync` both `journal.ndjson` and its parent
   stream directory `streams/<stream-hash>/`.
5. **Reopen through a writable `Store`** (`OpenExisting` / `open_existing` and
   `OpenExistingStream` / `open_existing_stream`). The derived per-stream cache
   files (`heads.idx`, `keys.idx`, `records.idx`) are watermarked against the
   journal and automatically rebuild when out of sync with the truncated
   journal.
6. **Reconcile in-flight writes** using `Reconcile` / `reconcile` for any
   idempotency key whose write outcome was interrupted (handling both `found`
   and unresolved `unknown` results as described above).

## 4. Managing disk growth for frequent or large revisions

Because `journal.ndjson` is append-only, workloads with frequent snapshot edits
or large payloads should combine three built-in mechanisms:

1. **Store large payloads as external bodies (`PutBody` / `put_body`).**
   Content-addressed bodies deduplicate identical blobs and keep
   `journal.ndjson` compact. Keep high-frequency ephemeral drafts (for example,
   unsaved UI keystrokes) outside the store and append intentional checkpoints.
2. **Monitor footprint with `StorageUsage` / `storage_usage`.**
   `Store.StorageUsage()` / `store.storage_usage()` (`StoreStorageUsage`, also
   available on `ReadOnlyStore`) reports store-wide external body bytes
   (`BodyBytes` / `body_bytes`) alongside per-stream journal, index, and
   seal-metadata bytes. `Stream.StorageUsage()` / `stream.storage_usage()`
   (`StreamStorageUsage`, also available on `ReadOnlyStream`) reports that
   stream's journal, derived-index, and seal-metadata byte counts (body bytes
   are accounted store-wide on `StoreStorageUsage` only). Use these metrics to
   trigger compaction on size or revision thresholds.
3. **Compact via sealed continuations and reclaim predecessors.**
   - Call `Store.SealAndCompactStream` / `store.seal_and_compact_stream` to
     seal the active source stream, open a continuation destination stream bound
     to the sealed cut, import only the retained revisions (`CompactedRecord`
     preserving `imported_from` provenance so historical pins still resolve via
     `ResolveSourcePin` / `resolve_source_pin`), and record
     `restrictions_reviewed`.
   - Set `reclaim_predecessor: true` (or call `ReclaimSealedAncestor` /
     `reclaim_sealed_ancestor` once active and inherited holds clear) to remove
     the sealed predecessor's raw journal and derived indexes while retaining
     its verified `stream-seal.json` and provenance chain.
   - Reclaim external bodies that are no longer referenced by any live or
     retained record using `Store.RemoveBody` / `store.remove_body` (which
     enforces eligibility, holds, and tombstone accounting under the store
     lock).
