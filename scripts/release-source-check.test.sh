#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Controls for release-source-check.py: toolchain selectors, .cargo config,
# build scripts, metabuild, cargo-features, symlinks, submodules, .lfsconfig,
# .gitattributes filters, escaping paths/globs and worktree drift are refused.
set -euo pipefail
# shellcheck source=scripts/release-test-fixture.sh
source "$(dirname "$0")/release-test-fixture.sh"
PYTHON_BIN="${PYTHON:-python3}"
export PYTHONDONTWRITEBYTECODE=1

"$PYTHON_BIN" -I -B "$fixture_root/scripts/release-source-check.py" HEAD --repo "$fixture_root" >/dev/null

repo="$fixture_dir/source"
mkdir -p "$repo/crates/recordprims/src" "$repo/config/release"
git -C "$repo" init -q -b main
git -C "$repo" config user.name fixture
git -C "$repo" config user.email fixture@example.invalid
git -C "$repo" config commit.gpgsign false
printf '[workspace]\nmembers = ["crates/recordprims"]\n' >"$repo/Cargo.toml"
printf '[package]\nname = "recordprims"\nreadme = "README.md"\ninclude = ["/Cargo.toml", "/src/**", "!/src/ignored.rs"]\n\n[lib]\npath = "src/lib.rs"\n' \
	>"$repo/crates/recordprims/Cargo.toml"
printf '* text=auto eol=lf\n/config/** -text -filter -ident -working-tree-encoding -diff -merge\n' >"$repo/.gitattributes"
printf '// synthetic\n' >"$repo/crates/recordprims/src/lib.rs"
printf 'synthetic\n' >"$repo/crates/recordprims/README.md"
printf 'recordprims\n' >"$repo/config/release/publishable-crates.txt"
fixture_commit "$repo" base
base="$(git -C "$repo" rev-parse HEAD)"
check() { "$PYTHON_BIN" -I -B "$fixture_root/scripts/release-source-check.py" "$(git -C "$repo" rev-parse HEAD)" --repo "$repo"; }
check >/dev/null

refuse() {
	expect_fail_with "$1" check
	git -C "$repo" reset -q --hard "$base"
}

printf '[toolchain]\nchannel = "nightly"\n' >"$repo/rust-toolchain.toml"
fixture_commit "$repo" toolchain
refuse 'toolchain selector'

printf '[lfs]\nurl = "https://example.invalid/lfs"\n' >"$repo/.lfsconfig"
fixture_commit "$repo" lfsconfig
refuse 'Git LFS configuration'

printf '*.rs filter=custom\n' >"$repo/.gitattributes"
fixture_commit "$repo" gitattr-filter
refuse 'gitattribute .*filter=custom'

printf '*.rs !filter\n' >"$repo/.gitattributes"
fixture_commit "$repo" gitattr-bang-filter
refuse 'gitattribute .*!filter'

printf '*.rs filter=unset\n' >"$repo/.gitattributes"
fixture_commit "$repo" gitattr-filter-unset
refuse 'gitattribute .*filter=unset'

printf '*.rs -filter=custom\n' >"$repo/.gitattributes"
fixture_commit "$repo" gitattr-minus-filter-val
refuse 'gitattribute .*-filter=custom'

printf '*.md ident\n' >"$repo/.gitattributes"
fixture_commit "$repo" gitattr-ident
refuse 'gitattribute .*ident'

printf '*.json working-tree-encoding=UTF-16\n' >"$repo/.gitattributes"
fixture_commit "$repo" gitattr-wte
refuse 'gitattribute .*working-tree-encoding=UTF-16'

printf '*.rs \rfilter=custom\n' >"$repo/.gitattributes"
fixture_commit "$repo" gitattr-cr-filter
refuse 'non-ASCII or control byte'

printf '*.rs \rident\n' >"$repo/.gitattributes"
fixture_commit "$repo" gitattr-cr-ident
refuse 'non-ASCII or control byte'

printf '*.json \rworking-tree-encoding=UTF-16\n' >"$repo/.gitattributes"
fixture_commit "$repo" gitattr-cr-wte
refuse 'non-ASCII or control byte'

printf '*.rs ident\0suffix\n' >"$repo/.gitattributes"
fixture_commit "$repo" gitattr-nul
refuse 'non-ASCII or control byte'

printf '*.rs\vfilter=custom\n' >"$repo/.gitattributes"
fixture_commit "$repo" gitattr-vtab
refuse 'non-ASCII or control byte'

printf '\357\273\277[attr]m -text\n*.rs m\n' >"$repo/.gitattributes"
fixture_commit "$repo" gitattr-bom-macro
refuse 'non-ASCII or control byte'

printf '\357\273\277"*"filter=custom\n' >"$repo/.gitattributes"
fixture_commit "$repo" gitattr-bom-quoted-filter
refuse 'non-ASCII or control byte'

printf '\357\273\277"*"ident\n' >"$repo/.gitattributes"
fixture_commit "$repo" gitattr-bom-quoted-ident
refuse 'non-ASCII or control byte'

printf '[attr]m -text\n*.rs m\n' >"$repo/.gitattributes"
fixture_commit "$repo" gitattr-macro
refuse 'attribute macros are not allowed'

printf '"*.rs" -text\n' >"$repo/.gitattributes"
fixture_commit "$repo" gitattr-quoted
refuse 'quoted gitattributes patterns are not allowed'

printf '"*"filter=unset\n' >"$repo/.gitattributes"
fixture_commit "$repo" gitattr-quoted-adjoining
refuse 'quoted gitattributes patterns are not allowed'

printf '*.rs custom-attr=1\n' >"$repo/.gitattributes"
fixture_commit "$repo" gitattr-unknown-token
refuse 'gitattribute .*custom-attr=1.* is not allowed'

printf '*.rs text=unset\n' >"$repo/.gitattributes"
fixture_commit "$repo" gitattr-ambig-text
refuse 'ambiguous gitattribute'

mkdir -p "$repo/crates/recordprims/.CARGO"
printf '[net]\nretry = 1\n' >"$repo/crates/recordprims/.CARGO/config.toml"
fixture_commit "$repo" cargo-config
refuse 'Cargo configuration'

printf 'fn main() {}\n' >"$repo/crates/recordprims/build.rs"
fixture_commit "$repo" build-rs
refuse 'build script'

printf '[package]\nname = "recordprims"\nbuild = "tools/gen.rs"\n' >"$repo/crates/recordprims/Cargo.toml"
fixture_commit "$repo" package-build
refuse 'build script'

printf '[package]\nname = "recordprims"\nmetabuild = ["x"]\n' >"$repo/crates/recordprims/Cargo.toml"
fixture_commit "$repo" package-metabuild
refuse 'metabuild is not allowed'

printf 'cargo-features = ["metabuild"]\n[package]\nname = "recordprims"\n' >"$repo/crates/recordprims/Cargo.toml"
fixture_commit "$repo" cargo-features
refuse 'cargo-features is not allowed'

ln -s "../Cargo.toml" "$repo/crates/recordprims/notes"
fixture_commit "$repo" symlink
refuse 'symlinks'

printf '[package]\nname = "recordprims"\nreadme = "../../../outside.md"\n' >"$repo/crates/recordprims/Cargo.toml"
fixture_commit "$repo" readme-escape
refuse 'package.readme must stay inside'

printf '[package]\nname = "recordprims"\nlicense-file = "/etc/hosts"\n' >"$repo/crates/recordprims/Cargo.toml"
fixture_commit "$repo" license-absolute
refuse 'package.license-file must stay inside'

printf '[package]\nname = "recordprims"\nlicense_file = "/etc/hosts"\n' >"$repo/crates/recordprims/Cargo.toml"
fixture_commit "$repo" license-underscore-absolute
refuse 'package.license_file must stay inside'

for bad_glob in '"../../secret"' '"//etc/hosts"' '"/../secret"' '"!//etc/hosts"' '"!C:/secret"' '"!/C:/secret"'; do
	printf '[package]\nname = "recordprims"\ninclude = [%s]\n' "$bad_glob" >"$repo/crates/recordprims/Cargo.toml"
	fixture_commit "$repo" "include-$bad_glob"
	refuse 'package.include entries'
done

printf '[package]\nname = "recordprims"\nreadme.workspace = true\n' >"$repo/crates/recordprims/Cargo.toml"
fixture_commit "$repo" inherited-readme
refuse 'package.readme may not be inherited'

printf '[package]\nname = "recordprims"\n\n[lib]\nproc-macro = true\n' >"$repo/crates/recordprims/Cargo.toml"
fixture_commit "$repo" proc-macro
refuse 'procedural macro'

printf '[project]\nname = "recordprims"\n' >"$repo/crates/recordprims/Cargo.toml"
fixture_commit "$repo" legacy-project
refuse 'legacy \[project\] table'

printf '[package]\nname = "recordprims"\n\n[dependencies]\nevil = { git = "https://example.invalid/evil.git" }\n' >"$repo/crates/recordprims/Cargo.toml"
fixture_commit "$repo" git-dep
refuse 'dependencies.evil uses git'

printf '[package]\nname = "recordprims"\n\n[patch.crates-io]\nsha2 = { path = "../sha2" }\n' >"$repo/crates/recordprims/Cargo.toml"
fixture_commit "$repo" patch-table
refuse '\[patch\] is not allowed'

git -C "$repo" update-index --add --cacheinfo "160000,$base,vendor/sub"
git -C "$repo" commit -qm submodule
refuse 'submodules'

tree="$fixture_dir/checkout"
git -C "$repo" worktree add -q --detach "$tree" "$base"
"$PYTHON_BIN" -I -B "$fixture_root/scripts/release-source-check.py" "$base" --repo "$repo" --worktree "$tree" >/dev/null
printf 'tampered\n' >>"$tree/crates/recordprims/README.md"
expect_fail_with 'checked-out bytes differ from the tagged blobs: crates/recordprims/README.md' \
	"$PYTHON_BIN" -I -B "$fixture_root/scripts/release-source-check.py" "$base" --repo "$repo" --worktree "$tree"
git -C "$repo" worktree remove --force "$tree"
echo '[ok] release-source-check controls passed'
