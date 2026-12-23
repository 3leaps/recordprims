# Contract pin: durable-record/v1 and record-collection/v0

recordprims implements `contract: durable-record/v1`. It also vendors
`contract: record-collection/v0` as a separately pinned family. Both are
pinned by immutable identity, never by branch.

| Field | Value |
| --- | --- |
| Repository | `3leaps/crucible` (public) |
| Commit | `5623e75b71d486c8fbd12b154d5fdc5e14b0c55a` (tag `v0.2.25`) |
| Family tree `schemas/durable-record/v1` | `64dd038bcc1aa596fdf0c9faed32c6ed6f0f8504` |
| Family tree `schemas/durable-record/v0` | `5c4c03d3502fa500436f551d2d2d2018989be19f` (v1 reuses the v0 record envelope and helpers) |
| Family tree `schemas/record-collection/v0` | `47bd13abbc630616ba105e7b927e5b1cb0002c3c` |
| Status | proposed / experimental (crucible ADR-0019); `record-collection/v0` proposed / experimental |

Every vendored `durable-record/v1`, `durable-record/v0`, and
`record-collection/v0` schema tree, vector, and reference script below has the
same Git object id at `v0.2.25` as at the previous pin, `v0.2.16` (`919f673`).
`docs/decisions/ADR-0019-durable-record-tombstoning.md` carries Markdown
formatting updates only, while `docs/standards/durable-record-contract.md` and
`docs/standards/durable-record-v1-contract.md` carry Markdown formatting updates
and update the upstream reference validator-profile metadata from `goneat`
`v0.6.8` to `v0.6.11`. `recordprims` CI runs `make contract-oracle` under
`goneat` `v0.6.12` (`goneat-tools-runner-glibc:v0.5.20`, matching upstream
`3leaps/crucible` `v0.2.25` CI), which shares the same
`github.com/santhosh-tekuri/jsonschema/v6@v6.0.3` Draft 2020-12
(`format_mode: assert`, `leap_policy: structural-leap/v1`) Stage 3 profile over
the unchanged schema and vector bytes.

## Vendored set: durable-record/v1

`contract/crucible/` holds these paths verbatim from the pinned commit, in
crucible's own relative layout, so the reference interpreter runs unmodified:

| Path | Git blob or tree |
| --- | --- |
| `schemas/durable-record/v1/` | tree `64dd038bcc1aa596fdf0c9faed32c6ed6f0f8504` |
| `schemas/durable-record/v0/` | tree `5c4c03d3502fa500436f551d2d2d2018989be19f` |
| `docs/standards/durable-record-v1-contract.md` | `c28385573caf4d35da953b93c829dca5b61c73e1` |
| `docs/standards/durable-record-contract.md` | `33b84b5856bf94357b838694ee78cea7877056a7` |
| `docs/decisions/ADR-0019-durable-record-tombstoning.md` | `5150b88d38f640cbe84926bdee2b320a5b863c7a` |
| `scripts/test-durable-record-v1-controls.py` | `e4fb1cc07970b17a515ebfd23256dcb3d23a6880` |
| `scripts/validate-durable-record-fixtures.py` | `d7652f1b546ee11d5f7cc92bfc91d44606dfa3f5` |
| `scripts/rfc8785-canonicalize.py` | `3fce69cb93ee4cd46cf595f6288cc0d53553e8a1` |
| `scripts/rfc3339-instant.py` | `1fbb9f09a9ed505c958888f91bc67cafad827a94` |

Archive identity, produced by
`git archive 5623e75 <the paths above, in table order> | shasum -a 256`:

```text
f5b2122dc173501facbbc8b96ad63e594599fe2e70c7e9712b1e492e13d4a3c2
```

## Vendored set: record-collection/v0

The collection reference script also reads the durable-record v1 record schema
and `scripts/rfc8785-canonicalize.py` from the set above.

| Path | Git blob or tree |
| --- | --- |
| `schemas/record-collection/v0/` | tree `47bd13abbc630616ba105e7b927e5b1cb0002c3c` |
| `scripts/test-record-collection-controls.py` | `d3b56849c459cb6f8062de56d958aa55941068b5` |

Archive identity, produced by
`git archive 5623e75 <the paths above, in table order> | shasum -a 256`:

```text
c3d3c5023a851824e916bf755670bf0009f726ed0ac9be9c45cd901930d974ae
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
