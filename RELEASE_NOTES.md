# Release Notes

The latest three releases, newest first. The complete history is in
[CHANGELOG.md](CHANGELOG.md); the notes for each release are in
[docs/releases/](docs/releases/). When a fourth release is added here, the
oldest is removed; its notes remain in `docs/releases/`.

---

## v0.1.1 - 2026-11-28

Patch release pinned to `3leaps/crucible` `v0.2.14` (`38e40aa`), adding
exact-pin serving, Go/Rust `store_invalid` stream-refusal parity, and the first
release to include the `recordprims` Rust crate preview for crates.io
publication from the common `v0.1.1` source tag.

- `Stream.ReadServed` / `Stream::read_served` read one exact revision pin
  through the serving path at one decision cut, collapsing non-servable pins to
  `not_served`.
- Go stream-path store refusals return `ErrStoreInvalid` (matching Rust), with
  indeterminate outcomes preserved when met after durable progress
  (`IsIndeterminate` in Go, `Error::StoreInvalidAfterProgress` in Rust).
- First release to include the `recordprims` `0.1.1` Rust crate preview (plain
  streams only), verified outside the checkout in CI; crates.io availability
  follows the separate digest-gated registry publication step after the
  immutable GitHub Release is published.
- Contract pin moved to `3leaps/crucible` `v0.2.14` (`durable-record/v1`
  unchanged; `record-collection/v0` vendored for contract checks only, with no
  implementation yet).
- One signed tag, `v0.1.1`, is the common source for the Go module and the
  `recordprims` `0.1.1` Rust crate.

Details: [docs/releases/v0.1.1.md](docs/releases/v0.1.1.md).

---

## v0.1.0 - 2026-11-23

The first minor release: the pure-Go `durable-record/v1` store
(`recordprims-fs/v2`) for use in applications, passing all 400 vectors of the
pinned `3leaps/crucible` `v0.2.10` contract.

- The Go module is supported; any breaking API change before 1.0 comes in a
  new minor release. Later 0.x releases open a `recordprims-fs/v2` store
  written by 0.1.0, or a store-format change ships with a documented
  migration and a changelog entry.
- Records conform to `durable-record/v1` as pinned; the contract itself is
  proposed and experimental upstream.
- `UseRequest.Selection` releases exact revisions for serve, export and reuse.
- Producer-instant helpers in Go and Rust.
- The Rust crate is a preview in the repository and is not published. The
  internal bucket stratum is experimental and has not been tested against a
  cloud storage provider.
- Not claimed: one store used from more than one host, network or cloud
  storage, or survival of power loss.
- One signed tag, `v0.1.0`. No registry package is published beyond the Go
  module tag.

Details: [docs/releases/v0.1.0.md](docs/releases/v0.1.0.md).

---

## v0.0.2 - 2026-11-11

The pure-Go `durable-record/v1` store (`recordprims-fs/v2`), passing all 400
vectors of the pinned `3leaps/crucible` `v0.2.10` contract. Pre-release; the
Rust twin and language bindings land before 0.1.0.

- Complete `durable-record/v1` journal and stream semantics in pure Go:
  streams, continuations, detached seals, content writes, keyed idempotency,
  protection holds, retirement, designated `body_removal_stream` recovery and
  removal eligibility, and `Release` with callback-scoped reader revocation.
- `recordprims-fs/v2` local filesystem store with watermarked stream indexes
  (`heads.idx`, `keys.idx`, `records.idx`) and bounded partial-write abort, plus
  the internal `ndjson-cas` conditional-PUT bucket stratum (`internal/stratum/bucketcas`).
- Pinned to `3leaps/crucible` `v0.2.10` (`400 / 400` v1 conformance vectors).
- One signed tag, `v0.0.2`. No registry package is published beyond the Go
  module tag.

Details: [docs/releases/v0.0.2.md](docs/releases/v0.0.2.md).
