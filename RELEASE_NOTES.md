# Release Notes

The latest three releases, newest first. The complete history is in
[CHANGELOG.md](CHANGELOG.md); the notes for each release are in
[docs/releases/](docs/releases/). When a fourth release is added here, the
oldest is removed; its notes remain in `docs/releases/`.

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

---

## v0.2.0 - 2026-12-15

Minor release pinned to `3leaps/crucible` `v0.2.16` (`919f673`), adding the
experimental Go `collection` package (`record-collection/v0`), removing the
deprecated flat filesystem admission fields in Go and Rust, and bounding schema
number-token conversion work.

- **Breaking:** removed `InitOptions.AllowOverlay`, `InitOptions.AllowTmpfs`,
  `OpenOptions.AllowOverlay`, and `OpenOptions.AllowTmpfs` in Go, and
  `OpenOptions::allow_overlay` in Rust.
  - Go migration: `InitOptions{AllowOverlay: true}` -> `InitOptions{FS: FSOptions{AllowOverlay: true}}` (same for `AllowTmpfs` and `OpenOptions`).
  - Rust migration: `OpenOptions { allow_overlay: true, ..Default::default() }` -> `OpenOptions { fs: FsOptions { allow_overlay: true, ..Default::default() }, ..Default::default() }`.
- **Experimental Go `collection` package (`github.com/3leaps/recordprims/collection`):**
  Go-only implementation of the proposed `record-collection/v0` contract (shape
  layer, `AppendCollection`, serving-mode `Verify`, collection-of-collections
  guide and tests, and local benchmark harness). May change in a `0.2.x`
  release while the contract is proposed.
  - Verified `complete_at_write` closure is not offered in this release
    (`AppendCollection` refuses it with `*ClosureRefusal` before publication;
    `Verify` reports `closure_unproven`).
  - Conformance ledger (`conformance/record-collection-v0-ledger.json`): 20 of
    27 vectors passing (13 `shape`, 5 `serving`, 2 test-only `audit-test`), 7
    deferred (6 `deferred-audit`, 1 `deferred-store`).
  - **Rust crate:** carries the `allow_overlay` removal and number-token bound
    only; **no collection support** in `0.2.0`.
- **Bounded number-token conversion work (Go and Rust):** shape validation
  refuses exponents with more than 18 significant digits as `local_limit`.
- **Known limitation (Windows, Rust):** opening an existing lock file on
  Windows rewrites its DACL to owner-only before verifying it, so a permissive
  existing lock file is adopted rather than refused when the caller holds
  `WRITE_DAC`.
- One signed tag, `v0.2.0`, is the common source for the Go module and the
  `recordprims` `0.2.0` Rust crate.

Details: [docs/releases/v0.2.0.md](docs/releases/v0.2.0.md).
