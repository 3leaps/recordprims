#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Synthetic end-to-end control for scripts/ci-crate-verify.sh inside
# release-tooling-test (so Linux Bookworm Python 3.11.2 CI exercises the exact
# release.yml crate verification script on every PR).
set -euo pipefail
# shellcheck source=scripts/release-test-fixture.sh
source "$(dirname "$0")/release-test-fixture.sh"
PYTHON_BIN="${PYTHON:-python3}"
export PYTHON="$PYTHON_BIN" PYTHONDONTWRITEBYTECODE=1

msrv="$(sed -n 's/^rust-version = "\(.*\)"/\1/p' "$fixture_root/Cargo.toml" | head -n 1)"
if ! command -v cargo >/dev/null || ! RUSTUP_TOOLCHAIN="$msrv" rustc --version 2>/dev/null | grep -q "^rustc $msrv "; then
	echo "error: ci-crate-verify.test.sh needs cargo/rustc with the $msrv toolchain" >&2
	exit 1
fi

version="0.1.2"
tag="v$version"
repo="$fixture_dir/repo"
mkdir -p "$repo/crates/recordprims/src" "$repo/config/release" "$repo/.github/workflows" "$repo/scripts"
cp "$fixture_root/.github/workflows/release.yml" "$repo/.github/workflows/release.yml"
cp "$fixture_root/scripts/ci-crate-verify.sh" "$repo/scripts/ci-crate-verify.sh"
cp "$fixture_root/scripts/release-crates.py" "$repo/scripts/release-crates.py"
cp "$fixture_root/scripts/release-source-check.py" "$repo/scripts/release-source-check.py"
cp "$fixture_root/scripts/release-index-entry.py" "$repo/scripts/release-index-entry.py"
chmod +x "$repo/scripts/ci-crate-verify.sh"

printf '%s\n' "$version" >"$repo/VERSION"
printf '/target\n' >"$repo/.gitignore"
printf 'recordprims\n' >"$repo/config/release/publishable-crates.txt"
cat >"$repo/Cargo.toml" <<EOF
[workspace]
resolver = "2"
members = ["crates/recordprims"]

[workspace.package]
version = "$version"
edition = "2021"
rust-version = "$msrv"
license = "MIT OR Apache-2.0"
repository = "https://github.com/3leaps/recordprims"
homepage = "https://github.com/3leaps/recordprims"
authors = ["3leaps Architecture Council"]
publish = true
EOF
cat >"$repo/crates/recordprims/Cargo.toml" <<'EOF'
[package]
name = "recordprims"
description = "Synthetic test crate"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true
repository.workspace = true
homepage.workspace = true
authors.workspace = true
publish.workspace = true
readme = "README.md"
include = ["/Cargo.toml", "/src/**", "/README.md"]
EOF
printf '# synthetic\n' >"$repo/crates/recordprims/README.md"
cat >"$repo/crates/recordprims/src/lib.rs" <<'EOF'
pub fn ok() -> bool { true }

#[cfg(test)]
mod tests {
    #[test]
    fn works() { assert!(super::ok()); }
}
EOF
(cd "$repo" && RUSTUP_TOOLCHAIN="$msrv" cargo generate-lockfile --quiet)

git -C "$repo" init -q -b main
git -C "$repo" config user.name fixture
git -C "$repo" config user.email fixture@example.invalid
git -C "$repo" config commit.gpgsign false
git -C "$repo" config tag.gpgsign false
git -C "$repo" add -A
git -C "$repo" commit -qm "release $version"
git -C "$repo" tag -a -m "recordprims $version" "$tag"
commit="$(git -C "$repo" rev-parse HEAD)"
tag_obj="$(git -C "$repo" rev-parse "refs/tags/$tag")"

out_dir="$fixture_dir/verified-out"
(cd "$repo" && RECORDPRIMS_RELEASE_TAG="$tag" GITHUB_RUN_ID=98765 GITHUB_RUN_ATTEMPT=1 ./scripts/ci-crate-verify.sh recordprims "$out_dir" >/dev/null)

[[ -f "$out_dir/recordprims-$version.crate" ]]
[[ -f "$out_dir/recordprims.identity.json" ]]
"$PYTHON_BIN" -I -B - "$out_dir/recordprims-$version.crate" "$out_dir/recordprims.identity.json" "$tag" "$tag_obj" "$commit" "$version" <<'PY'
import hashlib
import json
import sys

crate_path, id_path, tag, tag_obj, commit, version = sys.argv[1:]
digest = hashlib.sha256(open(crate_path, "rb").read()).hexdigest()
ident = json.load(open(id_path, encoding="utf-8"))
assert ident["format"] == "recordprims-crate-verification/v0", ident
assert ident["tag"] == tag, ident
assert ident["object"] == tag_obj, ident
assert ident["commit"] == commit, ident
assert ident["crate"] == "recordprims", ident
assert ident["version"] == version, ident
assert ident["sha256"] == digest, ident
assert ident["run_id"] == "98765" and ident["run_attempt"] == "1", ident
PY
echo '[ok] ci-crate-verify end-to-end control passed'
