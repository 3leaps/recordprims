# Release Notes

The latest three releases, newest first. The complete history is in
[CHANGELOG.md](CHANGELOG.md); the notes for each release are in
[docs/releases/](docs/releases/). When a fourth release is added here, the
oldest is removed; its notes remain in `docs/releases/`.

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

---

## v0.1.2 - 2026-11-30

Patch release pinned to `3leaps/crucible` `v0.2.14` (`38e40aa`), with library
code unchanged from `v0.1.1` (`v0.1.1` has a signed tag only and no GitHub
Release or crates.io package), and the first GitHub Release to include the
`recordprims` Rust crate preview for crates.io publication from the common
`v0.1.2` source tag.

- `Stream.ReadServed` / `Stream::read_served` read one exact revision pin
  through the serving path at one decision cut, collapsing non-servable pins to
  `not_served`.
- Go stream-path store refusals return `ErrStoreInvalid` (matching Rust), with
  indeterminate outcomes preserved when met after durable progress
  (`IsIndeterminate` in Go, `Error::StoreInvalidAfterProgress` in Rust).
- Includes the `recordprims` `0.1.2` Rust crate preview (plain streams only),
  verified outside the checkout in CI (with Python 3.11.0+ archive extraction);
  crates.io availability follows the separate digest-gated registry publication
  step after the immutable GitHub Release is published.
- Contract pin moved to `3leaps/crucible` `v0.2.14` (`durable-record/v1`
  unchanged; `record-collection/v0` vendored for contract checks only, with no
  implementation yet).
- One signed tag, `v0.1.2`, is the common source for the Go module and the
  `recordprims` `0.1.2` Rust crate.

Details: [docs/releases/v0.1.2.md](docs/releases/v0.1.2.md).
