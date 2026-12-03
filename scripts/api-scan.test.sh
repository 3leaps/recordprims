#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# api-scan refuses each leak of a canonprims type through recordprims' exported
# Go and Rust APIs, fails closed on Rust discovery/read errors and silent
# child exits, and accepts internal-only use. In-process Go unit tests run
# first (including a 200-iteration alias type-parameter determinism check), then
# every case runs the real gate against a scratch copy of the tracked tree.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"

(cd "$root" && GOWORK=off CGO_ENABLED=0 go test -count=1 ./internal/tools/apiscan)

scratch_raw="$(mktemp -d)"
scratch="$(cd "$scratch_raw" && (pwd -W 2>/dev/null || pwd -P))"
trap 'rm -rf "$scratch_raw"' EXIT
repo="$scratch/repo"
mkdir "$repo"
git -C "$root" ls-files -z | tar -C "$root" --null -T - -cf - | tar -xf - -C "$repo"
chmod +x "$repo/scripts/api-scan.sh"
seam="$repo/internal/canon/canon.go"
cp "$seam" "$scratch/seam.go"

# Under Windows ARM64 WOW64 emulation, MSYS2 fork() can rarely abort a child
# shell with exit code 0 and empty output before the script executes. Require
# `[ok] api-scan` whenever exit status is 0 (a genuine false-accept from
# api-scan.sh prints `[ok] api-scan` and is never retried).
scan() {
	local attempt rc
	for attempt in 1 2 3; do
		: >"$scratch/out"
		rc=0
		"$repo/scripts/api-scan.sh" >"$scratch/out" 2>&1 || rc=$?
		if [ "$rc" -eq 0 ] && ! tr -d '\r' <"$scratch/out" | grep -qx '\[ok\] api-scan'; then
			continue
		fi
		if [ "$rc" -ne 0 ] && [ ! -s "$scratch/out" ]; then
			continue
		fi
		return "$rc"
	done
	echo "error: api-scan produced no completion or diagnostic output after 3 attempts" >&2
	cat "$scratch/out" >&2
	return 2
}

plant() {
	cp "$scratch/seam.go" "$seam"
	if [ -n "$2" ]; then printf '\n%s\n' "$2" >>"$seam"; fi
	printf 'package recordprims\n\nimport (\n\tcp "github.com/3leaps/canonprims/canon"\n\t"github.com/3leaps/recordprims/internal/canon"\n)\n\nvar _ = cp.JCS\nvar _ = canon.Digest\n\n%s\n' "$1" >"$repo/zz_probe.go"
	(cd "$repo" && GOWORK=off CGO_ENABLED=0 go build ./...) || { echo "error: probe does not compile: $1" >&2; exit 1; }
}
refused() {
	plant "$2" "${3:-}"
	if scan; then
		echo "error: accepted: $1" >&2
		cat "$scratch/out" >&2
		exit 1
	fi
	grep -q 'exposes sibling type github.com/3leaps/canonprims' "$scratch/out" || {
		echo "error: $1: refused for another reason" >&2; cat "$scratch/out" >&2; exit 1
	}
}
accepted() {
	plant "$2" "${3:-}"
	scan || { echo "error: refused: $1" >&2; cat "$scratch/out" >&2; exit 1; }
}

refused 'aliased import' 'func F() cp.Limits { return cp.DefaultLimits() }'
refused 'internal re-export' 'func F() canon.L { return canon.L{} }' 'type L = cp.Limits'
refused 'unused type param' 'type Box[T cp.Scheme] struct{}'
refused 'private field param' 'type Box[T cp.Scheme] struct{ value T }'
alias_loops="${RECORDPRIMS_APISCAN_ALIAS_LOOPS:-5}"
plant 'type A[T cp.Scheme] = []int' ''
for _ in $(seq 1 "$alias_loops"); do
	if scan; then
		echo "error: accepted: alias type param" >&2
		cat "$scratch/out" >&2
		exit 1
	fi
	grep -q 'exposes sibling type github.com/3leaps/canonprims' "$scratch/out" || {
		echo "error: alias type param: refused for another reason" >&2; cat "$scratch/out" >&2; exit 1
	}
done
refused 'generic func constraint' 'func F[T cp.Scheme]() {}'
refused 'exported field' 'type S struct{ R cp.Refusal }'
accepted 'internal use' 'func F() (string, error) { return canon.Digest([]byte("{}")) }'
accepted 'private generic' 'type box[T cp.Scheme] struct{ value T }'
accepted 'clean generic' 'type Box[T any] struct{ value T }'

# A package whose `go list` record exceeds 64 KiB is still scanned: the leak
# sits in a package listed with enough files to pass that size.
plant 'func Leaked(cp.Scheme) {}' ''
for i in $(seq -w 1 2400); do
	printf 'package recordprims\n' >"$repo/zz_pad_with_a_long_file_name_$i.go"
done
# Size by the shortest form of the record, the bare file list, so the control
# holds for any reader format.
size="$(cd "$repo" && GOWORK=off CGO_ENABLED=0 go list -f '{{join .GoFiles ""}}' . | wc -c | tr -d ' ')"
[ "$size" -gt 65536 ] || { echo "error: file list is $size bytes, want over 64 KiB" >&2; exit 1; }
if scan; then
	echo "error: accepted: leak in a package with a long listing" >&2
	cat "$scratch/out" >&2
	exit 1
fi
grep -q 'exposes sibling type github.com/3leaps/canonprims' "$scratch/out" || {
	echo "error: long listing: refused for another reason" >&2; cat "$scratch/out" >&2; exit 1
}
rm -f "$repo"/zz_pad_with_a_long_file_name_*.go

# Rust public re-exports and public signatures naming a sibling crate fail
# (including lines that mix recordprims:: with a sibling crate).
rm -f "$repo/zz_probe.go"
cp "$scratch/seam.go" "$seam"
rs_lib="$repo/crates/recordprims/src/lib.rs"
cp "$rs_lib" "$scratch/lib.rs"
printf '\npub use canonprims::Limits;\n' >>"$rs_lib"
if scan; then
	echo "error: accepted: Rust pub use sibling crate" >&2
	cat "$scratch/out" >&2
	exit 1
fi
grep -q 'Rust public API names a sibling crate' "$scratch/out" || {
	echo "error: Rust pub use: refused for another reason" >&2; cat "$scratch/out" >&2; exit 1
}
cp "$scratch/lib.rs" "$rs_lib"
printf '\npub fn bad_sig(_: recordprims::Store, _: canonprims::Limits) {}\n' >>"$rs_lib"
if scan; then
	echo "error: accepted: Rust pub fn sibling crate signature" >&2
	cat "$scratch/out" >&2
	exit 1
fi
grep -q 'Rust public API names a sibling crate' "$scratch/out" || {
	echo "error: Rust pub fn: refused for another reason" >&2; cat "$scratch/out" >&2; exit 1
}
cp "$scratch/lib.rs" "$rs_lib"

# Rust discovery/read failures fail closed (non-regular .rs entry, empty crates/,
# and missing crates/ directory).
mkdir "$repo/crates/recordprims/src/unreadable.rs"
if scan; then
	echo "error: accepted: non-regular .rs entry in crates/" >&2
	cat "$scratch/out" >&2
	exit 1
fi
grep -q 'apiscan: rust scan:.*expected regular Rust source file' "$scratch/out" || {
	echo "error: non-regular .rs: refused for another reason" >&2; cat "$scratch/out" >&2; exit 1
}
rmdir "$repo/crates/recordprims/src/unreadable.rs"

mv "$repo/crates" "$scratch/crates.saved"
mkdir "$repo/crates"
if scan; then
	echo "error: accepted: empty crates/ directory" >&2
	cat "$scratch/out" >&2
	exit 1
fi
grep -q 'apiscan: rust scan:.*no Rust source files found' "$scratch/out" || {
	echo "error: empty crates/: refused for another reason" >&2; cat "$scratch/out" >&2; exit 1
}
rmdir "$repo/crates"
if scan; then
	echo "error: accepted: missing crates/ directory" >&2
	cat "$scratch/out" >&2
	exit 1
fi
grep -q 'apiscan: rust scan:' "$scratch/out" || {
	echo "error: missing crates/: refused for another reason" >&2; cat "$scratch/out" >&2; exit 1
}
mv "$scratch/crates.saved" "$repo/crates"

# A scanner process that exits 0 with empty stdout (e.g. an aborted child
# under Windows ARM64 emulation) is a failure, never [ok].
apiscan_main="$repo/internal/tools/apiscan/main.go"
cp "$apiscan_main" "$scratch/apiscan_main.go"
printf 'package main\nfunc main() {}\n' >"$apiscan_main"
if scan; then
	echo "error: accepted silent scanner exit 0 without completion token" >&2
	cat "$scratch/out" >&2
	exit 1
fi
grep -q 'scanner exited 0 without completion token' "$scratch/out" || {
	echo "error: silent scanner: refused for another reason" >&2; cat "$scratch/out" >&2; exit 1
}
cp "$scratch/apiscan_main.go" "$apiscan_main"

# A tree that does not compile is a failure, never [ok].
printf 'package recordprims\n\nfunc Broken() { undefined() }\n' >"$repo/zz_probe.go"
if scan; then
	echo "error: accepted a tree that does not compile" >&2
	cat "$scratch/out" >&2
	exit 1
fi

echo "[ok] api-scan controls: aliased import, internal re-export, generic constraints, fields, Rust sibling leaks and discovery errors, silent exit, a leak behind a >64 KiB listing; internal and clean generic use pass; broken build fails"
