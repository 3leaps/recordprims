# Release Notes

The latest three releases, newest first. The complete history is in
[CHANGELOG.md](CHANGELOG.md); the notes for each release are in
[docs/releases/](docs/releases/). When a fourth release is added here, the
oldest is removed; its notes remain in `docs/releases/`.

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

---

## v0.1.4 - 2026-12-07

Patch release pinned to `3leaps/crucible` `v0.2.16` (`919f673`), with one fix
to body reads in `Release` and `ReadServed` with `full_content`.

- `Release` and `ReadServed` with `full_content`, in Go and Rust, decide holds,
  retirement and selection before reading any body file, and read each
  distinct body file once per call. Outcomes and frames are unchanged.
- No API change; the contract pin is unchanged.
- One signed tag, `v0.1.4`, is the common source for the Go module and the
  `recordprims` `0.1.4` Rust crate.

Details: [docs/releases/v0.1.4.md](docs/releases/v0.1.4.md).

---

## v0.1.3 - 2026-12-02

Patch release pinned to `3leaps/crucible` `v0.2.16` (`919f673`), adding
non-creating store and stream openers (`OpenExisting` / `open_existing` and
`OpenExistingStream` / `open_existing_stream`), shared filesystem verification
options (`FSOptions` / `FsOptions`), durable lock-file pre-creation on `Init`,
Rust `OwnedStream` handles, `canonprims` `0.1.5`, and `PDR-0013` byte-exact
repository data checks.

- `OpenExisting` / `recordprims::open_existing` and `Store.OpenExistingStream` /
  `Store::open_existing_stream` open an initialized store or stream without
  creating directories, journals or index files on disk, returning
  `ErrStoreNotFound` / `Error::StoreNotFound` (`store_not_found`) and
  `ErrStreamNotFound` / `Error::StreamNotFound` (`stream_not_found`).
- `Init` / `recordprims::init` durably pre-creates the empty regular `lock` file
  (`0600` on Unix) before `STORE` commits; root and subdirectory confinement is
  hardened on Unix and Windows.
- Shared `FSOptions` (Go) and re-exported `FsOptions` (Rust) unify filesystem
  admission flags across `InitOptions` and `OpenOptions` (retaining deprecated
  flat fields until `0.2.0`).
- Rust `Store` shares its verified root through `Arc` (`Store: Clone`) and adds
  `OwnedStream` (`open_stream_owned`, `open_existing_stream_owned`,
  `Stream::into_owned`) so stream handles can outlive a borrowed `Store`.
- Contract pin moved to `3leaps/crucible` `v0.2.16` (`919f673`), `canonprims`
  updated to `0.1.5`, and `.gitattributes` + `make byte-exact` enforce
  `PDR-0013` byte-exact repository data across Linux, macOS and Windows
  (`core.autocrlf=true`).
- One signed tag, `v0.1.3`, is the common source for the Go module and the
  `recordprims` `0.1.3` Rust crate.

Details: [docs/releases/v0.1.3.md](docs/releases/v0.1.3.md).
