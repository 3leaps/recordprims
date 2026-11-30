# Release Notes

The latest three releases, newest first. The complete history is in
[CHANGELOG.md](CHANGELOG.md); the notes for each release are in
[docs/releases/](docs/releases/). When a fourth release is added here, the
oldest is removed; its notes remain in `docs/releases/`.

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

---

## v0.1.1 - 2026-11-28

Signed tag `v0.1.1` only; no GitHub Release or crates.io package was published
for `0.1.1`. Superseded by `v0.1.2` with identical library code.

- Added `Stream.ReadServed` / `Stream::read_served`, Go `ErrStoreInvalid`
  stream-refusal parity (`Error::StoreInvalidAfterProgress` in Rust), the
  `3leaps/crucible` `v0.2.14` contract pin, standalone `crates/recordprims`
  packaging, and the digest-gated crates.io release tooling.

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
