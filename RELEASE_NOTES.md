# Release Notes

The latest three releases, newest first. The complete history is in
[CHANGELOG.md](CHANGELOG.md); the notes for each release are in
[docs/releases/](docs/releases/). When a fourth release is added here, the
oldest is removed; its notes remain in `docs/releases/`.

---

## v0.4.0 - 2026-12-26

Verify stream continuity after restarts or handoffs and catch up incrementally
on whole atomic journal groups without mutating a live store. This minor
release adds portable stream checkpoints and `ReadPage` / `read_page` in Go
and Rust, plus `#[non_exhaustive]` Rust outputs to accommodate future additive
fields and variants in `0.4.x`. Upgrading Rust consumers from `0.3.x` requires
pattern changes described below. No breaking Go API or on-disk store format
changes. Pinned to `3leaps/crucible` `v0.2.25` (`5623e75`).

- **Stable stream prefix inspection and verification (Go and Rust, additive):**
  added `StreamPrefix` (`Store`, `Capability`, `Stream`, `CutSeq`, `CutDigest`)
  with strict `"v": 1` canonical RFC 8785 JCS JSON encoding and parsing,
  zero-mutation `CurrentPrefix` / `current_prefix` and `VerifyPrefix` /
  `verify_prefix` on `Stream`, `ReadOnlyStream`, and Rust `OwnedStream` /
  `OwnedReadOnlyStream`, and store-level `VerifyStreamPrefix` /
  `verify_stream_prefix` on `Store` and `ReadOnlyStore` across live,
  detached-sealed (`recomputed`), and reclaimed predecessor (`recorded_seal`)
  streams and all seven `PrefixOutcome` values.
- **Stateless bounded pull cursor (`ReadPage` / `read_page`, Go and Rust,
  additive):** paginate complete atomic journal groups over `(after, through]`
  in ascending sequence order with `Page`, `PageGroup`, `PageEntry`, the total
  12-kind `PageEntryKind` trusted store-reader metadata projection (`Pin`
  populated only on `appended` and `revised`), independent per-field
  `PageLimits` defaults (`64` groups, `1024` entries, `1 MiB` canonical entry
  bytes; ceilings `1,048,576`, `1,048,576`, `64 MiB`) echoed on `AppliedLimits`
  / `applied_limits`, and typed `*ErrPageLimitExceeded` /
  `Error::PageLimitExceeded` (`ErrorCode::PageLimitExceeded`) and
  `*ErrPrefixMismatch` / `Error::PrefixMismatch` (`ErrorCode::PrefixMismatch`)
  refusals.
  Each `ReadPage` call replays the journal from the first entry.
  The same applies to Rust `read_page`. `PageLimits` bounds the returned
  projection rather than internal replay work, and individual page split
  boundaries are not a cross-version stability contract.
- **Breaking (Rust source migration — `#[non_exhaustive]` outputs):**
  marked 27 existing library-constructed output structs (`HeadInfo`,
  `RevisionView`, `Receipt`, `ReleaseResult`, `FrameHeader`, `ServedRead`,
  `BodyRef`, `Profile*`, `StreamInfo`, `StreamSeal`, `CompactionResult`,
  `ReclaimResult`, `*StorageUsage`, etc.) and 5 output enums
  (`DamagedTailKind`, `FrameKind`, `ReleaseOutcome`, `RemoveBodyOutcome`,
  `ServedReadOutcome`) `#[non_exhaustive]` alongside the new `0.4.0`
  output/budget types, while keeping caller-constructed inputs and coordinates
  (`StreamPrefix`, `Pin`, `PublicationLease`, option/request structs, and input
  enums) exhaustive. Migrate by adding `..` in output struct patterns and a `_`
  wildcard arm in output enum `match` expressions.
- One signed tag, `v0.4.0`, is the common source for the Go module and the
  `recordprims` `0.4.0` Rust crate.

Details: [docs/releases/v0.4.0.md](docs/releases/v0.4.0.md).

---

## v0.3.1 - 2026-12-23

Patch release pinned to `3leaps/crucible` `v0.2.16` (`919f673`) with **no
breaking changes** in Go or Rust. Adds programmatic `OpenOrInit`
option-mismatch detection, automated end-to-end torn-tail recovery and
`ListStreams` discovery tests/docs, Rust example & crate README doctest
hardening, and read-only plus batched metadata-only verification for the
experimental Go `collection` package.

- **Programmatic `OpenOrInit` / `open_or_init` option-mismatch matching (Go and
  Rust):** added Go `ErrOptionMismatch` (wrapping `ErrStoreInvalid`, preserving
  exact `v0.3.0` message text) and Rust `Error::is_option_mismatch()` with
  `STORE_INVALID_IDEMPOTENCY_WINDOW_MISMATCH` /
  `STORE_INVALID_BODY_REMOVAL_STREAM_MISMATCH` constants, keeping
  `IdempotencyWindow` precedence and excluding store-integrity damage (such as
  profile digest mismatch).
- **Read-only and batched metadata-only `collection` verification (Go,
  experimental):**
  - Added additive `ReadOnlyStreamOpener`, `ExistingReadOnlyStreams` (opening
    both plain and continuation streams directly), and `VerifyReadOnly` over
    `*recordprims.ReadOnlyStore` (`OpenReadOnly` and `OpenSnapshot`).
  - Batched metadata-only (`Bodies: false`) `Verify`, `VerifyReadOnly`, and
    `AppendCollection` observations per stream via `Release(PurposeServe)`:
    after opening the stream, a fully served multi-member stream performs one
    batched read instead of one read per member (single-member streams skip
    batching and stay per-pin). The improvement applies to fully served
    multi-member streams: a stream with any unserved member discards the
    refused batch and falls back to plain per-pin `ReadServed` (one refused
    batch plus one read per member, i.e., `N+1` read passes), keeping result
    opacity unchanged from `v0.3.0` (constant execution timing is not claimed)
    and preserving `Cut: nil` on no-cut refusals. `Bodies: true` is unchanged
    and stays per-pin to bound peak body memory and lock holds.
- **Operational tests, docs, and Rust crate hygiene:** automated Go and Rust
  tests for the documented torn-tail recovery procedure and healthy-stream
  direct access when `ListStreams` fails closed, scoped `ListStreams` discovery
  docs (`seq=1` header check on live unsealed streams), exclusive tempdir
  cleanup in `crates/recordprims/examples/revisioned-cas.rs`, CI doctest checks
  for `crates/recordprims/README.md`, and cross-platform lock wording
  (`LOCK_EX`/`LOCK_SH` + Windows `LockFileEx`).
- One signed tag, `v0.3.1`, is the common source for the Go module and the
  `recordprims` `0.3.1` Rust crate.

Details: [docs/releases/v0.3.1.md](docs/releases/v0.3.1.md).

---

## v0.3.0 - 2026-12-22

Milestone release pinned to `3leaps/crucible` `v0.2.16` (`919f673`). **One
contract, two languages, 400/400 shared vectors:** the Rust crate reaches full
local-store (`recordprims-fs/v2`) parity with the pure-Go (cgo-free)
implementation, verified by bidirectional Go↔Rust cross-open without rewriting
indexes and laying the verified Rust core for planned TypeScript and Python
bindings. Both Go and Rust also gain everyday operational ergonomics
(`OpenOrInit`, `OpenReadOnly`, `OpenSnapshot`, `ListStreams`), a fix for the
`v0.2.0` Rust Windows lock-file DACL limitation, tighter Rust API visibility,
and expanded consumer documentation and examples.

- **Full Go and Rust `recordprims-fs/v2` parity (`400/400` vectors):** Rust now
  matches Go across the complete local-store surface — bodies, plain and
  continuation streams, detached stream seals, sealed-continuation compaction
  with predecessor reclamation, storage usage accounting, and bidirectional
  Go↔Rust cross-open without rewriting indexes (`collection` remains
  experimental and Go-only).
- **Zero-mutation inspection and stream discovery (Go and Rust):** added
  `OpenReadOnly` / `open_read_only` (`LOCK_SH`, zero writes), `OpenSnapshot` /
  `open_snapshot` (lockless inspection of quiescent copies), and `ListStreams`
  / `list_streams`.
- **Single-step store lifecycle (`OpenOrInit` / `open_or_init`, Go and Rust):**
  parent-confined single-leaf creation on Unix and Windows, `InitializedByOpen`
  / `initialized_by_open`, programmatic `ErrIncompleteInit` vs.
  `ErrDirectoryNotEmpty` classification, plus a macOS concurrent lock-open race
  fix.
- **Resolved `v0.2.0` Rust Windows limitation:** `open_lock_file` applies the
  owner-only DACL only on create and refuses pre-existing permissive lock
  files.
- **Breaking (Rust):** `recordprims::fsroot` is now private (`FsOptions`
  remains re-exported at crate root), internal `Error` constructors are
  `pub(crate)`, and `HeadInfo` / `RevisionView` gained
  `pub imported_from: Option<SourcePin>` (breaks struct literals and exhaustive
  destructuring). No Go API breaks (lock-file open failures on mutating Go
  operations now report `*IOError{Op: "lock"}` instead of `Op: "open"`).
- **Consumer docs and runnable Rust example:** added
  [docs/why-recordprims.md](docs/why-recordprims.md),
  [docs/using-recordprims.md](docs/using-recordprims.md), and
  `crates/recordprims/examples/revisioned-cas.rs`.
- One signed tag, `v0.3.0`, is the common source for the Go module and the
  `recordprims` `0.3.0` Rust crate.

Details: [docs/releases/v0.3.0.md](docs/releases/v0.3.0.md).
