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

| Need | Go | Rust | Creates / initializes store? | Lock behavior |
| --- | --- | --- | --- | --- |
| Create a new store in an existing empty directory | `Init` | `init` | Initializes an existing empty dir (fails if non-empty or absent) | Does not take the store lock before its emptiness check; concurrent first-time starts should use `OpenOrInit` / `open_or_init` |
| Open or initialize in one race-free step (most apps) | `OpenOrInit` | `open_or_init` | Creates leaf dir if absent, or initializes empty dir | Exclusive lock (`LOCK_EX` / exclusive `LockFileEx`) during init/open and per op |
| Open an initialized store (missing/uninitialized -> `ErrStoreInvalid`) | `Open` | `open` | Never creates or initializes | Exclusive lock (`LOCK_EX` / exclusive `LockFileEx`) per op (for both reads and writes) |
| Open only an already-initialized store (absent/empty -> `ErrStoreNotFound`) | `OpenExisting` | `open_existing` | Never creates or initializes | Exclusive lock (`LOCK_EX` / exclusive `LockFileEx`) per op (for both reads and writes) |
| Inspect a live store concurrently with zero mutations | `OpenReadOnly` | `open_read_only` | Never | Shared lock (`LOCK_SH` / shared `LockFileEx`) per op (`Release` holds it for the entire release) |
| Inspect a frozen copy or backup without OS locking | `OpenSnapshot` | `open_snapshot` | Never | None (caller guarantees quiescence) |

Use `ListStreams` / `list_streams` on either a `Store` or `ReadOnlyStore` to
discover existing streams (`ID`, `Mode`, `Continues`, `Sealed`, `Reclaimed`)
without opening each stream ahead of time. `ListStreams` / `list_streams`
**fails closed on the entire call** when discovery detects invalid discovery
metadata (a stray entry under `streams/`, a missing or invalid `seq=1`
`stream_opened` header, a hash mismatch, an invalid `stream-seal.json` or
`reclaimed.json` document, or a failed replay on a detached-sealed stream) or a
quarantine `SEALED` marker; sealed streams and sealed/reclaimed compaction
predecessors list cleanly with `Sealed: true`. For live unsealed streams,
discovery inspects only the `seq=1` header — verifying the rest of a live
journal (including detecting a torn tail) requires opening the stream. When
discovery fails on one stream directory, **healthy streams remain directly
accessible by known stream ID** via `OpenExistingStream` /
`open_existing_stream`; see §3 below for locating the offending directory.

### `OpenOrInit` / `open_or_init` notes

- Creates **at most the single leaf directory** under an existing, non-symlink
  parent directory (never `mkdir -p` / `create_dir_all`), with owner-only
  permissions (`0700` on Unix; protected inheritable owner-only DACL on
  Windows).
- Reports `Store.InitializedByOpen()` / `Store::initialized_by_open()` so
  callers can distinguish first-time initialization from opening an existing
  store.
- Distinguishes an incomplete prior initialization
  (`errors.Is(err, ErrIncompleteInit)` / `err.is_incomplete_init()`), a foreign
  non-empty directory (`errors.Is(err, ErrDirectoryNotEmpty)` /
  `err.is_directory_not_empty()`), and a creation-option mismatch against an
  existing store (`errors.Is(err, ErrOptionMismatch)` /
  `err.is_option_mismatch()`, checking `IdempotencyWindow` before
  `BodyRemovalStream` when both differ; store-integrity damage such as a
  profile digest mismatch does **not** match `ErrOptionMismatch`). On an option
  mismatch, open the store with `Open` / `OpenExisting` (or `open` /
  `open_existing`) and inspect the persisted `IdempotencyWindow` and
  `Profile().Runtime.BodyRemovalStream` — never re-initialize the directory.
  Root ownership and permission/DACL checks run **before** the
  directory-emptiness check, so a foreign non-empty directory with permissive
  permissions (for example Unix mode `0755`) is refused on permissions rather
  than `ErrDirectoryNotEmpty`. For the full operator remedy and `lock`-only
  rules, see [docs/storage-strata.md](storage-strata.md).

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
`record_id` or `Pin`, `Release` when exporting or processing a stream under
explicit use-purpose rules (`serve`, `export`, `reuse`), or `ReadPage` /
`read_page` (§6 below) when paginating whole journal groups in ascending
sequence order from a caller-persisted `StreamPrefix` cursor.

## 2. Per-operation locking, contention, and optimistic concurrency (CAS)

**Store locking is per operation, not held for the lifetime of an open `Store`
handle.** Multiple handles in the same process or across processes on the same
host can keep a `Store` open simultaneously. Each operation acquires the store
lock (Unix advisory `LOCK_EX` / `LOCK_SH`; Windows exclusive or shared
`LockFileEx`), performs its work, and releases the lock before returning:

- **Zero default timeout (fail-fast contention):** `LockTimeout` /
  `lock_timeout` on `OpenOptions`, `OpenOrInitOptions`, and `ReadOnlyOptions`
  defaults to **zero**. When another handle holds a conflicting lock, the call
  fails immediately with `ErrLocked` / `Error::Locked`. Concurrent callers
  should set a positive `LockTimeout` / `lock_timeout` or retry on `ErrLocked`
  / `Error::Locked`.
- **Writable `Store` reads take the exclusive lock too:** every operation on a
  writable `Store` or `Stream` — including reads such as `Head`, `ReadServed`,
  and `ListStreams` — acquires the exclusive lock. Use `OpenReadOnly` /
  `open_read_only` when concurrent readers should share access without
  blocking each other.
- **Read-only `Release` and batched `collection` verification lock duration:**
  on a `ReadOnlyStore`, `Release` holds the shared lock for the **entire
  duration** of frame delivery (so a slow sink delays concurrent writers). In
  the Go `collection` package, metadata-only (`Bodies: false`) `Verify`,
  `VerifyReadOnly`, and `AppendCollection` observations batch all distinct
  members on a stream into one `Release` call when every member on that stream
  is served (reducing total lock time dramatically while making the single
  longest lock hold proportional to that stream's member count; `Bodies: true`
  stays per-pin so peak body memory and lock holds remain bounded). Concurrent
  writers using the default zero `LockTimeout` will see `ErrLocked` immediately
  while a batched `Release` is running — set a positive `LockTimeout` or retry
  on `ErrLocked`, or use `OpenSnapshot` / `open_snapshot` over a quiescent copy
  for long-running offline exports and verifications.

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

### Locating an offending stream when `ListStreams` fails closed

`ListStreams` / `list_streams` refuses the entire call when discovery detects a
quarantine marker (`SEALED`), a stray entry under `streams/`, a missing or
invalid `seq=1` `stream_opened` header, a hash mismatch, an invalid
`stream-seal.json` or `reclaimed.json` document, or a failed replay on a
detached-sealed stream, and intentionally omits host paths and internal stream
hashes from its error text. (For live unsealed streams, `ListStreams` checks
only the `seq=1` header; verifying the remainder of a live journal, such as
detecting a torn tail, requires opening the stream.) Healthy streams still open
directly by stream ID via `OpenExistingStream` / `open_existing_stream`. To
identify the offending directory under `<store>/streams/`:

1. **Check for a quarantine marker or stray file:** inspect `streams/` for any
   non-directory entry or any `streams/<stream-hash>/SEALED` marker file.
2. **Map known stream IDs to directory hashes:** compute
   `<stream-hash>` = first 16 bytes of SHA-256 of the UTF-8 stream ID (32
   lowercase hex characters) and open each known stream directly via
   `OpenExistingStream` / `open_existing_stream` (or `VerifyStreamSeal` for
   sealed/reclaimed streams) to see which stream fails.
3. **Inspect remaining stream headers offline:** for any directory under
   `streams/<stream-hash>/`, inspect either `reclaimed.json` +
   `stream-seal.json` (reclaimed stream) or line 1 of `journal.ndjson`
   (`stream_opened` naming `"stream":"<stream-id>"`, verifying that
   `sha256(<stream-id>)[:32]` equals `<stream-hash>`). Repair or quarantine the
   offending directory outside the store before resuming store-wide discovery.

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

## 5. Capturing and verifying committed stream prefixes

Use a saved `StreamPrefix` to verify that a stream has not diverged after a
restart, snapshot publication, or handoff to another reader. Inspection and
verification leave store bytes unchanged and do not seal the stream against
future writes:

- **Stream-handle capture and verification (live or detached-sealed streams):**
  - Go: `(*Stream).CurrentPrefix(ctx)`, `(*Stream).VerifyPrefix(ctx, expected)`,
    `(*ReadOnlyStream).CurrentPrefix(ctx)`, and
    `(*ReadOnlyStream).VerifyPrefix(ctx, expected)`
  - Rust: `current_prefix()` and `verify_prefix(&expected)` on `Stream`,
    `OwnedStream`, `ReadOnlyStream`, and `OwnedReadOnlyStream`
- **Store-level verification (live, detached-sealed, and reclaimed streams):**
  - Go: `(*Store).VerifyStreamPrefix(ctx, expected)` and
    `(*ReadOnlyStore).VerifyStreamPrefix(ctx, expected)`
  - Rust: `Store::verify_stream_prefix(&expected)` and
    `ReadOnlyStore::verify_stream_prefix(&expected)`
- **Portable `"v": 1` JSON encoding:**
  `FormatStreamPrefixJSON` / `ParseStreamPrefixJSON` (plus `MarshalJSON` /
  `UnmarshalJSON` on `StreamPrefix` in Go) and `StreamPrefix::to_json_bytes` /
  `StreamPrefix::from_json_bytes` (in Rust) serialize canonical RFC 8785 JCS
  JSON (`{"capability":"contract: durable-record/v1","cut_digest":"sha256:...","cut_seq":...,"store":"...","stream":"...","v":1}`)
  and reject unknown fields, duplicate member names, non-integer or out-of-range
  `cut_seq` values, and non-canonical digests with `ErrSchema` /
  `Error::Schema`.

### Outcomes, `PrefixBasis`, and locking

Treat `exact` and `extended` as confirmation that the saved prefix matches.
Other outcomes do not confirm continuity, even when the call returns no error.

All prefix calls are strictly zero-mutation: they never create streams, never
write or sync `heads.idx` / `keys.idx` / `records.idx`, and never salvage a
prefix from a damaged tail (replaying and validating the full journal when
journal bytes are present).

- **Choose `OpenReadOnly` or `OpenSnapshot` for observers:** calling
  `CurrentPrefix`, `VerifyPrefix`, or `VerifyStreamPrefix` on a writable
  `Store` / `Stream` / `OwnedStream` holds the exclusive store lock (`LOCK_EX`
  / exclusive `LockFileEx`) for the whole call, including full replay when
  journal bytes remain. Cross-process observers
  on a live store should use `OpenReadOnly` / `open_read_only` (shared lock),
  and offline verifiers inspecting a quiescent copy or backup should use
  `OpenSnapshot` / `open_snapshot` (no lock file created or touched).
- **Outcomes (`PrefixOutcome`):**
  - `"exact"` (`PrefixExact` / `PrefixOutcome::Exact`): `expected` matches the
    current tip (`Basis: "recomputed"`) or the final sealed cut of a reclaimed
    stream (`Basis: "recorded_seal"`).
  - `"extended"` (`PrefixExtended` / `PrefixOutcome::Extended`): `expected` is
    an earlier complete committed cut (`1 <= expected.CutSeq < tip.CutSeq`)
    whose `CutDigest` matches the replayed journal (or a recorded entry in
    verified `reclaimed.json` `historical_cuts`).
  - `"digest_mismatch"` (`PrefixDigestMismatch` /
    `PrefixOutcome::DigestMismatch`): a complete or recorded cut exists at
    `expected.CutSeq`, with a different `CutDigest`.
  - `"beyond_tip"` (`PrefixBeyondTip` / `PrefixOutcome::BeyondTip`):
    `expected.CutSeq` exceeds the stream's current tip or final sealed cut.
  - `"incomplete_group"` (`PrefixIncompleteGroup` /
    `PrefixOutcome::IncompleteGroup`): `expected.CutSeq` falls inside a
    multi-entry atomic journal group rather than on a complete group boundary.
  - `"identity_mismatch"` (`PrefixIdentityMismatch` /
    `PrefixOutcome::IdentityMismatch`): `expected` is well-formed, and `Store`,
    `Capability`, or `Stream` differs from the target handle or store (`Observed`
    and `SealedFinal` are both omitted).
  - `"reclaimed_unavailable"` (`PrefixReclaimedUnavailable` /
    `PrefixOutcome::ReclaimedUnavailable`): on a reclaimed stream
    (`Basis: "recorded_seal"`), `1 <= expected.CutSeq < seal.CutSeq` is not
    present in `reclaimed.json` `historical_cuts` (for example, a mid-group
    sequence number).
- **Live vs. reclaimed basis (`PrefixBasis`):** when journal bytes are replayed
  (`Basis: "recomputed"`), `PrefixVerification.Observed` / `observed` carries
  the live tip in the same locked view (omitted on `"identity_mismatch"`).
  After `ReclaimSealedAncestor` removes a sealed predecessor's raw journal,
  stream-handle opens continue to return `ErrStreamSealed` /
  `Error::StreamSealed`, while store-level `VerifyStreamPrefix` /
  `verify_stream_prefix` verifies against the authenticated detached
  `stream-seal.json` and `reclaimed.json` summary (`Basis: "recorded_seal"`,
  populating `SealedFinal` / `sealed_final` and leaving `Observed` / `observed`
  empty).

## 6. Incremental metadata tailing with `ReadPage` / `read_page`

Use `ReadPage` / `read_page` to catch up incrementally on committed journal
activity without splitting atomic groups or mutating the store. Pages contain
metadata in ascending sequence order; save a `StreamPrefix` to resume after a
restart. Each call still replays the full journal, so page limits bound the
returned projection rather than replay work.

Available stream handles:

- **Go (takes `ctx context.Context`; `ctx` cancellation applies to Go):**
  - `(*Stream).ReadPage(ctx, after, through, limits) (Page, error)`
  - `(*ReadOnlyStream).ReadPage(ctx, after, through, limits) (Page, error)`
- **Rust (available on all four stream handle types; no cancellation parameter):**
  - `Stream::read_page(after, through, limits) -> Result<Page, Error>`
  - `OwnedStream::read_page(after, through, limits) -> Result<Page, Error>`
  - `ReadOnlyStream::read_page(after, through, limits) -> Result<Page, Error>`
  - `OwnedReadOnlyStream::read_page(after, through, limits) -> Result<Page, Error>`

### Traversal contract, budgets, and work model

- **Interval `(after, through]`:** omitting `after` (`nil` / `None`) starts
  before `seq = 1` and emits the `seq = 1` `"stream_opened"` group first.
  Omitting `through` (`nil` / `None`) captures the stream's live
  `CurrentPrefix` in the same locked view, returns it as `Page.Through` /
  `page.through`, and bounds the page to it. Pass that fixed `Through` on
  subsequent calls to finish a multi-page traversal against a stable upper
  bound while writers continue appending. Repeating `ReadPage` when
  `after == through` returns an empty page with `AtBound == true` and
  `NextAfter == through`; pass `through = nil` / `None` on the next poll to
  capture a new upper prefix.
- **Validation and failure safety:** both `after` and `through` (when supplied)
  are verified against the same live stream view before returning data.
  Malformed inputs, `after.CutSeq > through.CutSeq`, or limit values above
  ceiling fail determinately with `ErrSchema` / `Error::Schema`; valid tokens
  that do not match the live stream fail with `*ErrPrefixMismatch` /
  `Error::PrefixMismatch` (`ErrorCode::PrefixMismatch`, reporting `Bound` and
  the `PrefixVerification`, omitting `Observed` on `"identity_mismatch"`). On
  any error or Go `ctx` cancellation, `ReadPage` returns no usable `NextAfter`;
  persist `NextAfter` (via `FormatStreamPrefixJSON` /
  `StreamPrefix::to_json_bytes`) only after committing derived consumer state.
- **Independent per-field `PageLimits` defaults and ceilings:** each zero field
  on `PageLimits` defaults independently (`DefaultPageMaxGroups` /
  `DEFAULT_PAGE_MAX_GROUPS = 64`, `DefaultPageMaxEntries` /
  `DEFAULT_PAGE_MAX_ENTRIES = 1024`, `DefaultPageMaxBytes` /
  `DEFAULT_PAGE_MAX_BYTES = 1 MiB`; ceilings `1,048,576` groups/entries and
  `64 MiB` canonical RFC 8785 JCS journal-entry bytes); there is no unlimited
  mode, and `Page.AppliedLimits` / `page.applied_limits` echoes the effective
  limits. If the first complete atomic group after `after` exceeds any applied
  limit, `ReadPage` fails determinately with `*ErrPageLimitExceeded` /
  `Error::PageLimitExceeded` (`ErrorCode::PageLimitExceeded`) with zero cursor
  advance; a later oversized group ends a non-empty page cleanly at the
  preceding complete group (`AtBound == false`).
- **Work-model and boundary disclosures:**
  1. **Each `ReadPage` / `read_page` call replays the journal from the first
     entry.** `PageLimits` bounds only the returned `Page` projection, not the
     internal memory or I/O of the replay.
  2. **Individual page split boundaries are not a cross-version stability
     contract;** only `(after, through]` coverage and whole-group atomicity are
     normative.
  3. **Use `OpenReadOnly` (`LOCK_SH`) for cross-process tailing:** calling
     `ReadPage` / `read_page` on a writable `Stream` / `OwnedStream` holds the
     exclusive store lock (`LOCK_EX` / exclusive `LockFileEx`) for the full
     replay before releasing it on return.

### Trusted store-reader metadata projection and `Release` interaction

`ReadPage` / `read_page` is a trusted store-reader metadata projection isolated
from `Release`, `ReadServed`, and `collection` verification:

- Each `PageEntry` reports only `Seq`, `Kind` (one of the 12 closed
  `PageEntryKind` values matching `durable-record/v1` `journal-entry.schema.json`
  `type`), `At`, and `Pin` (populated **only** on `"appended"` and
  `"revised"`). Payloads, labels, idempotency keys, retirement/conflict
  `record_id` values, protection requests, authorization, provenance, and
  external body bytes are excluded.
- **`Through` never freezes authorization:** a `"tombstoned"` hold applied
  after `Through` was captured still blocks `Release` and `ReadServed` from
  delivering an earlier `Pin`.
- **Empty-selection guard:** never pass an empty `Selection` derived from a
  control-only or empty `Page` to `Release` / `release` — an empty `Selection`
  requests every eligible revision on the stream.
- **Handling control entries and explicit-selection refusals:** unlike a
  full-stream `Release` (which omits held revisions in `Omitted`), an explicit
  `Selection` refuses the entire `Release` call with `"protected_use"` if any
  selected `Pin` is ineligible. When a page carries `"tombstoned"`,
  `"untombstoned"`, `"retired"`, or `"restrictions_reviewed"` entries — or when
  an explicit-selection `Release` refuses with `"protected_use"` — re-evaluate
  individual pins or fall back to a full `Release` rescan under the consumer's
  purpose (for example `PurposeReuse` with `ClosureMetadataOnly` when
  rebuilding state that includes retired records).
