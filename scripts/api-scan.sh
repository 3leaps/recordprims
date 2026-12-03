#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Exported-API scan (repository-classes P7, rule 2): no sibling prim package or
# crate path appears in recordprims' public API. Sibling prims are third-party
# for this rule: wrap them, never re-export them.
#
# Go and Rust are checked in one native pass by internal/tools/apiscan
# (-crates crates):
#   Go: type-checks every non-internal package and walks reachable types and
#       AST-declared generic type parameters.
#   Rust: walks crates/ (skipping target/), failing closed on any traversal or
#         read error or empty file set, and refuses `pub use` / `pub extern crate`
#         or public item signatures naming a sibling crate.
#         (A rustdoc-JSON check replaces this once stable.)
# Require an explicit stdout completion token so an aborted child returning 0
# under Windows ARM64 emulation cannot masquerade as a clean scan.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "${root}"

go_out=""
if ! go_out="$(GODEBUG=gotypesalias=1 GOENV=off GOWORK=off CGO_ENABLED=0 go run ./internal/tools/apiscan -crates crates)"; then
  exit 1
fi
go_out="${go_out%$'\r'}"
if [[ "$go_out" != "[ok] apiscan ("*" go packages, "*" rust files)" ]]; then
  echo "api-scan: scanner exited 0 without completion token" >&2
  exit 1
fi

echo "[ok] api-scan"
