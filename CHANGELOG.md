# Changelog

All notable changes to this project are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0] - 2026-12-26

Verify stream continuity across restarts and handoffs, and catch up on whole
atomic journal groups without mutating a live store in Go or Rust. Rust output
types gain `#[non_exhaustive]` to allow additive fields and variants in future
`0.4.x` releases; upgrading from `0.3.x` requires the pattern changes below.
No breaking Go API or on-disk store format changes.

- **Rust `#[non_exhaustive]` outputs (Rust crate, minor-version
  source migration):**
  - Added `#[non_exhaustive]` to all existing library-constructed output
    structs and enums in `recordprims` so future additive fields or variants do
    not force semver-breaking migrations:
    - **Structs (27):** `AncestorSealRef`, `BodyRef`, `CompactionResult`,
      `ContinuationState`, `FrameHeader`, `HeadInfo`, `ImportedPinMapping`,
      `Profile`, `ProfileBuild`, `ProfileDeletion`, `ProfileRuntime`,
      `ProtectionReceipt`, `Receipt`, `ReclaimResult`, `Reconciliation`,
      `ReleaseResult`, `RemoveBodyResult`, `RestrictionReviewResult`,
      `RetireResult`, `RevisionView`, `SealStreamResult`, `SealTrustProfile`,
      `ServedRead`, `StoreStorageUsage`, `StreamInfo`, `StreamSeal`,
      `StreamStorageUsage` (alongside the new `0.4.0` output/budget structs
      `Page`, `PageEntry`, `PageGroup`, `PageLimits` [with `Default` and
      `with_max_*` builders], and `PrefixVerification`)
    - **Enums (5):** `DamagedTailKind`, `FrameKind`, `ReleaseOutcome`,
      `RemoveBodyOutcome`, `ServedReadOutcome` (alongside the 13 previously
      `#[non_exhaustive]` enums and the new `0.4.0` enums `PageEntryKind`,
      `PrefixBasis`, `PrefixBound`, and `PrefixOutcome`)
    - **Caller-constructed input/coordinate types remain exhaustive:**
      `Authorization`, `CompactedRecord`, `CompactionRequest`, `Continues`,
      `FsOptions`, `InitOptions`, `Mode`, `OpenOptions`, `OpenOrInitOptions`,
      `Pin`, `ProtectionRequest`, `Provenance`, `PublicationLease`,
      `ReadOnlyOptions`, `ReclaimRequest`, `RemoveBodyReason`,
      `RemoveBodyRequest`, `RestrictionReview`, `RetireReason`,
      `SealStreamRequest`, `SnapshotOptions`, `SourcePin`, `StreamPrefix`,
      `SystemClock`, `UseClosure`, `UsePurpose`, `UseRequest`, and `Write`
    - **Migration:** include `..` when destructuring output structs (for
      example `let HeadInfo { pin, retired, .. } = head;`) and include a `_`
      wildcard arm when `match`ing output enums (for example on
      `ReleaseOutcome`, `ServedReadOutcome`, `FrameKind`, `DamagedTailKind`,
      and `RemoveBodyOutcome`)
- **Stateless bounded pull cursor (Go and Rust, additive):**
  - Added zero-mutation `ReadPage` / `read_page` across `Stream`,
    `ReadOnlyStream`, and Rust `OwnedStream` / `OwnedReadOnlyStream` over
    `(after, through]` in ascending journal sequence order, returning `Page`,
    `PageGroup`, and `PageEntry` with the total 12-kind `PageEntryKind`
    trusted store-reader metadata projection (`Pin` populated only on
    `appended` and `revised`, verified against the pinned
    `durable-record/v1/journal-entry.schema.json` `type` enum)
  - Added `PageLimits` with independent per-field defaults (`64` groups,
    `1024` entries, `1 MiB` canonical RFC 8785 JCS journal-entry bytes) and
    ceilings (`1,048,576` groups/entries, `64 MiB` bytes), echoed on
    `Page.AppliedLimits` / `page.applied_limits`, plus typed determinate
    refusals `*ErrPageLimitExceeded` / `Error::PageLimitExceeded`
    (`ErrorCode::PageLimitExceeded`, zero cursor advance when the first group
    exceeds budget) and `*ErrPrefixMismatch` / `Error::PrefixMismatch`
    (`ErrorCode::PrefixMismatch`, `PrefixBound`)
  - Work model:
    Each `ReadPage` call replays the journal from the first entry.
    The same applies to Rust `read_page`. `PageLimits` bounds the returned
    projection rather than internal replay work, and individual page split
    boundaries are not a cross-version stability contract
  - `Through` does not freeze hold enforcement: later holds still block
    `Release` / `ReadServed` of earlier pins. Skip `Release` when a page yields
    no pins for an explicit selection; an empty `Selection` requests all
    eligible revisions. Errors and Go context cancellation return no usable
    `NextAfter`.
  - Added Go and Rust tests covering eight scenarios (including consumer
    restart-equivalence against full `Release` with `PurposeReuse` and
    `ClosureMetadataOnly`), bidirectional Go↔Rust `make crosscheck` cursor
    boundary and portable `"v": 1` `StreamPrefix` persistence checks, and local
    `make bench-cursor` replay-cost benchmarks
- **Stable stream prefix inspection and verification (Go and Rust, additive):**
  - Added `StreamPrefix` (`Store`, `Capability`, `Stream`, `CutSeq`,
    `CutDigest`) with strict portable `"v": 1` canonical JSON serialization and
    parsing (`StreamPrefixVersion`, `FormatStreamPrefixJSON`,
    `ParseStreamPrefixJSON`, `MarshalJSON`, `UnmarshalJSON` in Go;
    `STREAM_PREFIX_VERSION`, `StreamPrefix::to_json_bytes`,
    `StreamPrefix::from_json_bytes` in Rust)
  - Added zero-mutation `CurrentPrefix` / `current_prefix` and
    `VerifyPrefix` / `verify_prefix` on `Stream`, `ReadOnlyStream`, and Rust
    `OwnedStream` / `OwnedReadOnlyStream`, plus store-level
    `VerifyStreamPrefix` / `verify_stream_prefix` on `Store` and
    `ReadOnlyStore` covering live, detached-sealed (`PrefixBasisRecomputed` /
    `PrefixBasis::Recomputed`), and reclaimed predecessor streams
    (`PrefixBasisRecordedSeal` / `PrefixBasis::RecordedSeal`) across the full
    7-outcome `PrefixOutcome` matrix (`exact`, `extended`, `digest_mismatch`,
    `beyond_tip`, `incomplete_group`, `identity_mismatch`,
    `reclaimed_unavailable`). `Observed` carries the recomputed tip and
    `SealedFinal` the recorded final seal; both are omitted on
    `identity_mismatch`. Journal validation fails closed on the whole stream.
  - Added conformance negative controls against the 5 vendored
    `durable-record/v1` `seal-*` vectors, external consumer snapshot
    publication tests, and bidirectional Go↔Rust `make crosscheck` verification
- Contract pin moved to `3leaps/crucible` `v0.2.25` (`5623e75`). Every vendored
  `durable-record/v1`, `durable-record/v0`, and `record-collection/v0` schema,
  vector, and reference script is byte-identical to `v0.2.16`;
  `ADR-0019-durable-record-tombstoning.md` carries Markdown formatting updates,
  while `durable-record-contract.md` and `durable-record-v1-contract.md` carry
  Markdown formatting and non-normative upstream validator-profile metadata
  (`goneat` `v0.6.8` to `v0.6.11`) updates.
- CI and release workflows moved to digest-pinned
  `ghcr.io/fulmenhq/goneat-tools-runner-glibc:v0.5.20` (`goneat` `v0.6.12`,
  Go `1.26.12`).

## [0.3.1] - 2026-12-23

- **Programmatic `OpenOrInit` / `open_or_init` option-mismatch matching (Go and
  Rust, additive):**
  - Go: added `ErrOptionMismatch` wrapping `ErrStoreInvalid` with unchanged
    error messages (`idempotency window mismatch`,
    `body_removal_stream mismatch`), preserving `IdempotencyWindow` precedence
    when both differ and excluding store-integrity failures (such as a profile
    digest mismatch)
  - Rust: exported `STORE_INVALID_IDEMPOTENCY_WINDOW_MISMATCH`,
    `STORE_INVALID_BODY_REMOVAL_STREAM_MISMATCH`, and
    `Error::is_option_mismatch()`, preserving existing `store_invalid_reason()`
    strings and excluding store-integrity failures
  - Extended `make crosscheck` to verify `option_mismatch` and window-first
    precedence across Go and Rust
- **Experimental Go `collection` package — read-only verification and batched
  metadata-only reads (`github.com/3leaps/recordprims/collection`):**
  - Added additive `ReadOnlyStreamOpener`, `ExistingReadOnlyStreams`, and
    `VerifyReadOnly` supporting `*recordprims.ReadOnlyStore` (`OpenReadOnly`
    and `OpenSnapshot`). `ExistingReadOnlyStreams` opens both plain and
    continuation streams directly, while `ExistingStreams` on `*Store`
    remains unchanged (callers on writable stores continue supplying a custom
    opener for continuation members)
  - Batched metadata-only (`Bodies: false`) member reads per stream via
    `Release(PurposeServe)` across `Verify`, `VerifyReadOnly`, and
    `AppendCollection`: after opening the stream, a fully served multi-member
    stream performs one batched read instead of one read per member (single-member
    streams skip batching and stay per-pin). The improvement applies to
    **fully served multi-member streams**: a stream with any unserved member
    discards speculative batch state and falls back to plain per-pin
    `ReadServed` (one refused batch plus one read per member, i.e., `N+1`
    read passes) without exposing refusal reasons, counts, or omissions,
    preserving `Cut: nil` on `protection_unavailable` no-cut refusals and
    result opacity (unchanged from `v0.3.0`; constant execution timing is not
    claimed). `Bodies: true` is unchanged and stays per-pin so peak body
    memory and per-call lock holds stay bounded
- **Operational tests, docs, and Rust crate hygiene:**
  - Added end-to-end automated tests in Go and Rust covering the documented
    torn-tail operator recovery procedure (`DamagedTornLine` and
    `DamagedIncompleteGroup`) and confirming healthy streams remain directly
    openable by ID when another stream fails `ListStreams` / `list_streams`
    closed
  - Clarified `ListStreams` / `list_streams` discovery scope (whole-call
    failure on invalid discovery metadata or quarantine `SEALED` marker;
    `seq=1` header check only on live unsealed streams; `Sealed: true`
    reserved for sealed streams and sealed/reclaimed predecessors), option-mismatch
    recovery (`Open`/`OpenExisting`, never re-initialize), batched verification
    lock hold next to `LockTimeout`, and cross-platform locking (`LOCK_EX`/
    `LOCK_SH` and Windows `LockFileEx`)
  - Updated `crates/recordprims/examples/revisioned-cas.rs` to acquire
    exclusive temp-directory ownership via `fs::create_dir` before arming an
    RAII cleanup guard, and compile-checked `crates/recordprims/README.md` in
    CI via `#[cfg(doctest)]`
  - Updated `collection/doc.go` experimental version note from `0.2.x` to
    `0.3.x`

## [0.3.0] - 2026-12-22

- **Breaking (Rust):** tightened crate public visibility to match the Go
  package boundary — `recordprims::fsroot` is now private (`recordprims::FsOptions`
  remains re-exported at the crate root) and internal `Error` constructor
  helpers (`store_invalid`, `schema`, `journal_invalid`, `io`,
  `with_cleanup_io`) are now `pub(crate)`; additionally, `HeadInfo` and
  `RevisionView` each gained `pub imported_from: Option<SourcePin>` (breaking
  struct literals and exhaustive destructuring on those all-public structs)
- Rust `durable-record/v1` conformance completed at 400/400 vectors in
  `conformance/v1-ledger-rust.json`, bringing the Rust crate to full
  `recordprims-fs/v2` local-store parity with Go
- Rust continuations, detached stream seals, sealed-continuation compaction
  with predecessor reclamation, and storage usage accounting (`continuation_state`,
  `establish_restrictions`, `resolve_source_pin`, `seal_stream`,
  `verify_stream_seal`, `seal_and_compact_stream`, `reclaim_sealed_ancestor`,
  `storage_usage`) across `Store`, `Stream`, and `OwnedStream`, verified in
  `make crosscheck` (byte-identical journals, `heads.idx`/`records.idx`
  indexes, and bodies; per-store IDs, keys, and keyed digests excepted);
  `.fulmen/repo.yaml` locks Profile B (`bindings.rust: shipped`)
- Fixed (Rust, Windows): `open_lock_file` applies the owner-only security
  descriptor only when creating a new `lock` file, refusing a pre-existing
  permissive `lock` file instead of silently rewriting its DACL (resolves the
  `v0.2.0` known limitation)
- Read-only inspection and stream discovery in Go and Rust: `OpenReadOnly` /
  `open_read_only` (`LOCK_SH`, zero mutations), `OpenSnapshot` /
  `open_snapshot` (lockless inspection of quiescent copies), `ReadOnlyStore`,
  `ReadOnlyStream`, Rust `OwnedReadOnlyStream`, and `ListStreams` /
  `list_streams` returning sorted `StreamInfo` entries
- Single-step store lifecycle in Go and Rust: `OpenOrInit` / `open_or_init`,
  `OpenOrInitOptions`, `Store.InitializedByOpen` / `Store::initialized_by_open`,
  and programmatic distinction between incomplete store initialization
  (`ErrIncompleteInit` / `Error::is_incomplete_init()`) and foreign non-empty
  directories (`ErrDirectoryNotEmpty` / `Error::is_directory_not_empty()`);
  parent-confined single-leaf directory creation on Unix (`O_NOFOLLOW` +
  `mkdirat(0700)` + parent `fsync`) and Windows (held parent + relative
  `NtCreateFile` with protected inheritable owner-only SD)
- Fixed (Go and Rust, macOS): avoided a Darwin/XNU concurrent
  `openat(O_RDWR | O_CREAT | O_NOFOLLOW)` `ENOENT` race in `OpenLockFile` /
  `open_lock_file`
- Changed (Go): a lock-file open failure on a mutating operation now reports
  `*IOError{Op: "lock"}` where `v0.2.0` reported `Op: "open"`
- Documentation and examples: added positioning and use-case guide
  ([docs/why-recordprims.md](docs/why-recordprims.md)), consumer and operations
  guide ([docs/using-recordprims.md](docs/using-recordprims.md)) covering store
  openers, per-operation locking, CAS conflict retries, torn journal tail
  recovery, and compaction/reclamation disk-growth management, plus runnable
  Rust example `crates/recordprims/examples/revisioned-cas.rs`

## [0.2.0] - 2026-12-15

- **Breaking:** removed the deprecated flat filesystem admission fields. Go
  drops `InitOptions.AllowOverlay`, `InitOptions.AllowTmpfs`,
  `OpenOptions.AllowOverlay` and `OpenOptions.AllowTmpfs`; Rust drops
  `OpenOptions::allow_overlay`. `FS` / `fs` is now the only way to set them
  - Go migration: `InitOptions{AllowOverlay: true}` ->
    `InitOptions{FS: FSOptions{AllowOverlay: true}}` (same for `AllowTmpfs`
    and `OpenOptions`)
  - Rust migration: `OpenOptions { allow_overlay: true, ..Default::default() }` ->
    `OpenOptions { fs: FsOptions { allow_overlay: true, ..Default::default() }, ..Default::default() }`
- Shape validation parses number tokens in time and memory linear in their
  length. A number token whose exponent has more than 18 significant digits
  (after leading zeros) is refused as `local_limit` wherever a schema keyword
  reads it, which `Append` reports as `ErrSchema` / `Error::Schema`; a schema
  whose `minimum`, `maximum`, `const` or `enum` names such a number fails
  admission. Go and Rust apply the same limit
- Experimental Go package `collection`: the `record-collection/v0` payload
  shape layer (`NewSet`, `NewList`, `Payload`, `Parse`, `CheckSuccessor`),
  with no store operations. `Parse` keeps which optional fields a payload
  carried, so replaying it reproduces explicit defaults. The shape-only
  contract vectors run in the conformance suite, and
  `conformance/record-collection-v0-ledger.json` records which vectors are
  deferred to store or audit verification. The package may change in a 0.2.x
  release while the contract is proposed
- Experimental Go `collection.AppendCollection` and serving-mode
  `collection.Verify`. `AppendCollection` checks a successor against the exact
  predecessor revision read from the stream and appends conditioned on it,
  refuses a `complete_at_write` claim with `*ClosureRefusal` before
  publication, and returns member observations with their decision cuts to the
  caller. `Verify` reports one opaque `not_served` for every unserved pin and,
  with `VerifyOptions.Bodies`, checks every body byte. The record-collection
  ledger marks each passing vector `shape`, `serving` or test-only
  `audit-test`
- Collection-of-collections pattern guide ([docs/collection-of-collections.md](docs/collection-of-collections.md))
  and tests covering groupings above the 10,000-member bound, held and missing
  leaves, cross-child duplicate semantics, parent `append_only` rules, and
  bounded/cancelled traversal reporting `incomplete`; `README.md` documents the
  experimental Go-only status of `collection` and that the Rust crate has no
  collection support
- Collection benchmark harness (`make bench-collections`, not run in CI)
  covering 10,000-member multi-stream verification, a 2,000-descriptor list,
  and `Verify` with bodies on large segments
- Release tooling: added `make release-find-run` (with run-attempt checks) and
  `make release-verify-checksums`, renamed the public-surface scan catalog
  variable to `RECORDPRIMS_LIMENSAFE_CATALOG_PATH`, and isolated
  release-ceremony tests from ambient environment variables

## [0.1.4] - 2026-12-07

- Fixed: `Release` and `ReadServed` with `full_content` decide holds,
  retirement and selection before reading any body, and read each distinct
  body file once per call, in Go and Rust. Outcomes and frames are unchanged.

## [0.1.3] - 2026-12-02

- Non-creating store and stream opens: `OpenExisting` / `open_existing` and
  `Store.OpenExistingStream` / `Store::open_existing_stream` open an
  initialized store or stream without creating anything on disk, returning
  `ErrStoreNotFound` / `Error::StoreNotFound` (`store_not_found`) on an absent
  path or an empty valid directory and `ErrStreamNotFound` /
  `Error::StreamNotFound` (`stream_not_found`) on an absent stream. A non-empty
  directory without valid store metadata stays `ErrStoreInvalid` /
  `Error::StoreInvalid`, and the designated body-removal stream stays
  `ErrSchema` / `Error::Schema`. Existing `Open` / `open` and `OpenStream` /
  `open_stream` keep their behavior
- Shared filesystem admission options: Go adds `FSOptions` (`InitOptions.FS`
  and `OpenOptions.FS`, combined via logical OR with the deprecated flat
  `AllowOverlay` and `AllowTmpfs` fields until `0.2.0`); Rust re-exports
  `fsroot::Options` at the crate root as `FsOptions` and deprecates
  `OpenOptions::allow_overlay` in favor of `OpenOptions::fs`
- Rust owned stream handles: `Store` shares its verified root handle through an
  `Arc` (`Store: Clone`), and `OwnedStream` (`Store::open_stream_owned`,
  `Store::open_existing_stream_owned`, `Stream::into_owned`) operates without
  borrowing `Store` by lifetime, remaining usable after the originating `Store`
  drops and releasing the root handle when the last handle drops
- Store initialization: `Init` / `init` pre-creates the empty `lock` file
  durably before `STORE` commits
- Contract pin moved to `3leaps/crucible` `v0.2.16` (`919f673`). Every vendored
  `durable-record/v1` and `record-collection/v0` schema, vector, ADR and
  reference script is byte-identical to `v0.2.14`; `durable-record-v1-contract.md`
  adds the non-normative known implementations and promotion status section
- Dependency: `canonprims` updated to `0.1.5` in Go and Rust
- Byte-exact repository data (`PDR-0013`): `.gitattributes` disables Git text
  and encoding conversions for vendored contracts, conformance vectors, schemas,
  release configuration, public keys and test fixtures, verified by
  `make byte-exact` and `make byte-exact-test` across Linux, macOS and Windows
  (`core.autocrlf=true`)
- Release tooling: `scripts/release-page.sh` retries empty post-create release
  list readbacks with bounded exponential backoff and fails closed immediately
  on malformed release-list payloads
- Bucket stratum (`internal/stratum/bucketcas`): content-addressed segment and
  checkpoint writes that report `already_exists` with an `unknown` commit
  outcome now read back the stored object and require byte equality before
  advancing the stream head, and determinate size-forced head compactions
  preserve the backend checkpoint error;
  [docs/storage-strata.md](docs/storage-strata.md) documents the readback rule
  and reclamation delete-retry behavior
- Build and CI hygiene: `internal/tools/apiscan` pins `types.Config.GoVersion`
  from the module's `go.mod`, checks alias type parameters across both package
  scope and AST declarations, runs the Rust sibling-crate scan in the same
  fail-closed pass, and requires a positive completion marker in
  `scripts/api-scan.sh`; `.fulmen/repo.yaml` marks `surfaces: [library]` and
  `bindings.go: shipped`

## [0.1.2] - 2026-11-30

- Release tooling: replace `TarFile.extractall(..., filter="data")` in
  `scripts/ci-crate-verify.sh` with a Python 3.11.0-compatible archive
  extractor (`scripts/release-crates.py unpack`) and add
  `scripts/ci-crate-verify.test.sh` to `make check`. Library code is unchanged
  from `0.1.1` (`v0.1.1` has a signed tag only and no GitHub Release or
  crates.io package)

## [0.1.1] - 2026-11-28

- `Stream.ReadServed` / `Stream::read_served`: read one exact pin through the
  serving path. It is a serve release whose selection is that pin, with the
  same hold, retirement and continuation checks at one cut, and it delivers at
  most that revision's frames. A held, retired or restricted revision, a body
  that cannot be delivered under full content, an absent pin and a wrong digest
  all give the one outcome `not_served`; stream-wide refusals keep their
  reason. The result reports the decision cut (absent when none could be
  established), the frames the decision covers and the delivery progress. A
  nil sink evaluates only. A malformed pin is a schema error. Go and Rust tests
  and the differential check cover it
- Example: `Lookup` and `Render` use `ReadServed`
- Contract pin moved to `3leaps/crucible` `v0.2.14` (`38e40aa`). The vendored
  `durable-record/v1` files are unchanged from `v0.2.10`. `record-collection/v0`
  (proposed, experimental) is vendored as a separately pinned family;
  `make contract-check` verifies every family and `make contract-oracle` also
  runs its reference controls. No implementation uses it yet
- Go: a store entry the confined root refuses (symlink, group or other
  permission bits, wrong owner, hardlink, special file, filesystem type) is
  `ErrStoreInvalid` wherever it is met, as in Rust. It was
  `io_error{class=other}` on stream paths. A refusal met after a durable step
  keeps an indeterminate outcome in both: Go `IsIndeterminate` reports it, and
  Rust returns the new `Error::StoreInvalidAfterProgress` (code
  `store_invalid`). Go and Rust tests cover a refused journal and stream
  directory on open, release and append
- Rust crate: first release packaged for crates.io preview publication
  (`recordprims` `0.1.1`), with crates.io availability following the separate
  verified registry publication step after the release tag and GitHub release.
  The crate packages from its own directory with its own README; the shape
  schemas, license texts and notice are copied into `crates/recordprims`, a
  check keeps each copy equal to its source, and `make crate-package` runs the
  packaged crate's tests outside the checkout. Tests that read the checkout's
  shared fixtures skip in the package and are required in the checkout
- Release tooling: CI runs `cargo publish --dry-run --locked -p recordprims`,
  the release source is checked for Cargo and path safety before compilation,
  and the `Release` workflow and maintainer ceremony verify and publish the
  `recordprims` crate to crates.io through a digest-gated credential provider

## [0.1.0] - 2026-11-23

- `UseRequest.Selection` documented as it behaves: an explicit selection
  applies to serve, export and reuse; a selected held revision is refused for
  every purpose and a selected retired record is refused for serve. Go and Rust
  tests cover each purpose
- Example: `examples/project-record-writer`, a separate module with no
  compatibility promise, records project decisions and updates through the
  public Go API
- Producer instants: `NormalizeProducerInstant` / `normalize_producer_instant`
  turn a UTC instant observed at whole seconds, milliseconds or microseconds
  into the canonical six-digit spelling, refusing every other spelling;
  `ProducerInstant` / `producer_instant` format a native time value and refuse
  a sub-microsecond remainder instead of truncating it. Go and Rust share the
  vectors in `testdata/producer-instant.json`. The wire spelling and
  `ParseInstant` are unchanged
- Rust crate: verified store root with symlink, owner and permission checks
  (Unix and Windows), the cross-process store lock, content-addressed bodies
  (`put_body`, `remove_body`) and the `durable-record/v1` journal reader
- Rust plain streams: `Store::open_stream`, `Stream::append`, `retire`,
  `protect`, `head`, `revisions`, `reconcile` and `release`, with the derived
  stream indexes.
  Continuation streams and streams carrying compaction state are refused
- Rust conformance driver: the `durable-record/v1` vectors run through the
  Rust journal state, with its own ledger (`conformance/v1-ledger-rust.json`)
- Go/Rust differential check (`make crosscheck`): the same store, body and
  stream operations through both implementations must produce identical bytes,
  and each implementation opens stores written by the other
- Sealed-continuation compaction: `Store.SealStream`, `Store.VerifyStreamSeal`,
  `Store.SealAndCompactStream`, `Store.ReclaimSealedAncestor`,
  `Store.StorageUsage`, `Stream.EstablishRestrictions`,
  `Stream.ContinuationState`, `Stream.ResolveSourcePin` and
  `Stream.StorageUsage`; the bucket stratum gains `SealAndCompactStream` and
  `ReclaimSealedAncestor`, with a detached seal and a write-once reclamation
  summary
- Bucket stratum reclamation returns an indeterminate error on an unknown
  write of its summary or the head, before any segment is deleted
- [docs/storage-strata.md](docs/storage-strata.md): the guarantees a storage
  backend must provide
- Release ceremony and preflight hardening: `make release-github-preflight`
  (and `make release-preflight`) verifies GitHub-hosted workflow token
  permissions, the active `Tag Publish Protection` ruleset on `refs/tags/v*`,
  and immutable releases; tag verification reports the exact workflow-pin or
  signature failure cause without masking it behind a second error line, pins
  explicit OpenPGP `git` invocation flags, and honors `PYTHON` across ceremony
  and doctor scripts

## [0.0.2] - 2026-11-11

The pure-Go `durable-record/v1` store (`recordprims-fs/v2`), passing all 400
vectors of the pinned `3leaps/crucible` `v0.2.10` contract. Pre-release; the
Rust twin and bindings land before 0.1.0.

- Contract pin moved to `3leaps/crucible` `v0.2.10` (`24c8920`), with strict
  wire ingest (`numeric_domain` safe integers, duplicate-key and lone-surrogate
  refusal), bounded Draft 2020-12 schema validation (`strict-rfc` and
  `structural-leap/v1`), and the full 400-vector `durable-record/v1`
  conformance suite passing
- `durable-record/v1` journal engine: stream opening and continuations
  (`continues`, `imported_from`, `restrictions_reviewed`, detached stream
  seals and ancestor closure), content writes (`appended`, `revised`),
  stream-scoped idempotency windows (`live` and `remember`, `deduplicated` and
  `invalid_deduplication`, `accepted_key_reuse`), protection (`tombstoned` and
  `untombstoned` holds), keyed and unkeyed retirement, designated
  `body_removal_stream` lifecycle (`body_published`, `body_removal_started`,
  `body_removed`), removal eligibility (`P1`–`P5`), designated-stream recovery
  (`R1`–`R19`), and bounded out-of-space partial-write abort
- Public Go `Store` and `Stream` API (`recordprims-fs/v2`): `OpenStream`
  (`WithContinues`), `Append`, `Retire`, `Protect`, `Reconcile`, `Head`,
  `Revisions`, and `Release` (with callback-scoped `Frame` reader revocation
  and reentry refusal), designated-stream commit points for `PutBody` and
  `RemoveBody`, and watermarked local stream indexes (`heads.idx`, `keys.idx`,
  `records.idx`)
- Internal `ndjson-cas` conditional-PUT bucket stratum (`internal/stratum/bucketcas`):
  segmented NDJSON journal groups, `head.json` conditional-PUT linearization,
  journal checkpoints (bounding cold-start object reads while retaining full
  journal history), and indeterminate-outcome recovery
- `ParseInstant` accepts only the canonical v1 spelling,
  `YYYY-MM-DDTHH:MM:SS.ffffffZ`, and refuses offsets, other fraction lengths,
  a comma fraction and impossible dates and times
- A panic while `PutBody` stages a body (for example from the input reader) or
  holds the store lock no longer leaves the staged temporary file behind
- Content-addressed body APIs enforce the `durable-record` safe-integer domain
- ADR-0001 records the Profile B language plan: pure-Go and Rust twins under
  one contract, TypeScript (napi-rs) and Python (PyO3) from the Rust tree;
  Go `canonprims` dependency updated to `v0.1.4`
- `LICENSE-APACHE` and `LICENSE-MIT` are the verbatim license texts; the
  dual-license statement and project name notice move to a new `NOTICE` file
- Release and CI updates: generated one-line tag messages (`recordprims X.Y.Z`),
  printed anchor inputs on tag push, and Linux CI gates running inside the
  digest-pinned `goneat-tools-runner-glibc` `v0.5.15` container (`goneat v0.6.8`)

## [0.0.1] - 2026-10-27

The first tag. Pre-release; the API will change before 0.1.0.

- Go store foundation: `Init` and `Open` with a confined, verified store root
  (owner, permissions or DACL, no symlinks, special files or hard links), and
  a filesystem-type allowlist on macOS, Linux and Windows
- A cross-process store lock taken through the confined root
- Content-addressed bodies: `PutBody` and `RemoveBody` with publication leases,
  incarnation records and retention tombstones, idempotent by state, with
  `ErrBodyIncomplete` for retryable incomplete operations
- Published determinate and indeterminate error sets that carry no paths
- Release process: one signed tag per release (`vX.Y.Z`) for the Go module and
  the Rust crate, committed public signing pins and fingerprint anchors read
  from the tagged commit
- Repository checks: the vendored `durable-record/v1` contract pin and its
  oracle, sibling-prim allow-list, exported-API scan, workflow digest pins, a
  vocabulary-free content check, and a maintainer public-surface scan

[Unreleased]: https://github.com/3leaps/recordprims/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/3leaps/recordprims/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/3leaps/recordprims/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/3leaps/recordprims/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/3leaps/recordprims/compare/v0.1.4...v0.2.0
[0.1.4]: https://github.com/3leaps/recordprims/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/3leaps/recordprims/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/3leaps/recordprims/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/3leaps/recordprims/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/3leaps/recordprims/compare/v0.0.2...v0.1.0
[0.0.2]: https://github.com/3leaps/recordprims/compare/v0.0.1...v0.0.2
[0.0.1]: https://github.com/3leaps/recordprims/tree/v0.0.1
