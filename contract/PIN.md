# Contract pin: durable-record/v1 and record-collection/v0

recordprims implements `contract: durable-record/v1`. It also vendors
`contract: record-collection/v0` as a separately pinned family. Both are
pinned by immutable identity, never by branch.

| Field | Value |
| --- | --- |
| Repository | `3leaps/crucible` (public) |
| Commit | `919f6734a445e14fc1f205c8f93f382a79b158b8` (tag `v0.2.16`) |
| Family tree `schemas/durable-record/v1` | `64dd038bcc1aa596fdf0c9faed32c6ed6f0f8504` |
| Family tree `schemas/durable-record/v0` | `5c4c03d3502fa500436f551d2d2d2018989be19f` (v1 reuses the v0 record envelope and helpers) |
| Family tree `schemas/record-collection/v0` | `47bd13abbc630616ba105e7b927e5b1cb0002c3c` |
| Status | proposed / experimental (crucible ADR-0019); `record-collection/v0` proposed / experimental |

Every vendored schema tree, ADR and reference script below has the same Git
object id at `v0.2.16` as at the previous pin, `v0.2.14` (`38e40aa`);
`docs/standards/durable-record-v1-contract.md` adds the non-normative known
implementations and promotion status section.

## Vendored set: durable-record/v1

`contract/crucible/` holds these paths verbatim from the pinned commit, in
crucible's own relative layout, so the reference interpreter runs unmodified:

| Path | Git blob or tree |
| --- | --- |
| `schemas/durable-record/v1/` | tree `64dd038bcc1aa596fdf0c9faed32c6ed6f0f8504` |
| `schemas/durable-record/v0/` | tree `5c4c03d3502fa500436f551d2d2d2018989be19f` |
| `docs/standards/durable-record-v1-contract.md` | `731eae058e358d406efd40876d7fc2758bc91687` |
| `docs/standards/durable-record-contract.md` | `aac6b12939d6abba93c1c0bbbf159102473160b2` |
| `docs/decisions/ADR-0019-durable-record-tombstoning.md` | `284445edac42519cff7b4909808edc7a1e4cb62e` |
| `scripts/test-durable-record-v1-controls.py` | `e4fb1cc07970b17a515ebfd23256dcb3d23a6880` |
| `scripts/validate-durable-record-fixtures.py` | `d7652f1b546ee11d5f7cc92bfc91d44606dfa3f5` |
| `scripts/rfc8785-canonicalize.py` | `3fce69cb93ee4cd46cf595f6288cc0d53553e8a1` |
| `scripts/rfc3339-instant.py` | `1fbb9f09a9ed505c958888f91bc67cafad827a94` |

Archive identity, produced by
`git archive 919f673 <the paths above, in table order> | shasum -a 256`:

```text
ef29f9b80647257e906282eafb4b925842403dbf6d17540fdfc72002bd87904e
```

## Vendored set: record-collection/v0

The collection reference script also reads the durable-record v1 record schema
and `scripts/rfc8785-canonicalize.py` from the set above.

| Path | Git blob or tree |
| --- | --- |
| `schemas/record-collection/v0/` | tree `47bd13abbc630616ba105e7b927e5b1cb0002c3c` |
| `scripts/test-record-collection-controls.py` | `d3b56849c459cb6f8062de56d958aa55941068b5` |

Archive identity, produced by
`git archive 919f673 <the paths above, in table order> | shasum -a 256`:

```text
adc01db0ecaad5da29128f7a39532ff51375f3507af1c96f33b70fdf45325d76
```

`INVENTORY.sha256` lists the SHA-256 of every vendored file.

## Checks

`make contract-check` recomputes the Git object id of every vendored file and
tree from the bytes on disk, compares them with every vendored-set table, and
checks the inventory. Any drift fails. `make contract-oracle` runs the vendored v1
interpreter (`scripts/test-durable-record-v1-controls.py`) and the vendored
collection controls (`scripts/test-record-collection-controls.py`) against
their own vectors.

## Changing the pin

Move the pin deliberately, in its own change: re-vendor with `git archive`
from the new commit, regenerate the inventory, update this file, and review
the contract diff before any implementation change that depends on it.
