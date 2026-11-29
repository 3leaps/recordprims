#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Credential-free package verification of one crate, for CI: assemble the
# package archive without compiling, capture and protect its pre-execution
# SHA-256, compile and test from that exact packaged archive at the workspace
# MSRV, verify the archive digest did not change across verification, and write
# the verified archive and identity record.
#
# Usage: ci-crate-verify.sh CRATE OUT_DIR
set -euo pipefail
crate="${1:?crate required}"
out="${2:?output directory required}"
PYTHON_BIN="${PYTHON:-python3}"
root="$(cd "$(dirname "$0")/.." && pwd -P)"
[[ "$out" == /* && ! -e "$out" && ! -L "$out" ]] || {
	echo 'error: OUT_DIR must be an absolute path that does not exist' >&2
	exit 1
}
out_parent="$(cd "$(dirname "$out")" && pwd -P)" || {
	echo 'error: OUT_DIR parent must exist' >&2
	exit 1
}
case "$out_parent" in "$root" | "$root"/*)
	echo 'error: OUT_DIR must be outside the checkout' >&2
	exit 1
	;;
esac
out="$out_parent/$(basename "$out")"
cd "$root"
tag="${RECORDPRIMS_RELEASE_TAG:?RECORDPRIMS_RELEASE_TAG required}"
version="$(tr -d '\r\n' <VERSION)"
[[ "$tag" == "v$version" ]] || {
	echo "error: $tag does not match VERSION $version" >&2
	exit 1
}
grep -Fxq -- "$crate" config/release/publishable-crates.txt || {
	echo "error: $crate is not a published crate" >&2
	exit 1
}
commit="$(git rev-parse --verify "refs/tags/$tag^{commit}")"
[[ "$(git rev-parse HEAD)" == "$commit" ]] || {
	echo 'error: HEAD is not the release commit' >&2
	exit 1
}
[[ -z "$(git status --porcelain --untracked-files=all)" ]] || {
	echo 'error: clean checkout required' >&2
	exit 1
}
[[ -f .github/workflows/release.yml && ! -L .github/workflows/release.yml ]] || {
	echo 'error: .github/workflows/release.yml is required at the release commit' >&2
	exit 1
}
workflow_sha256="$("$PYTHON_BIN" -I -B -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' .github/workflows/release.yml)"
"$PYTHON_BIN" -I -B scripts/release-source-check.py "$commit"
msrv="$(sed -n 's/^rust-version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)"
[[ "$msrv" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
	echo 'error: workspace rust-version is required' >&2
	exit 1
}
registry="${RECORDPRIMS_CRATES_REGISTRY:-crates-io}"
sparse_index="${RECORDPRIMS_CRATES_INDEX:-https://index.crates.io/}"
index_flags=()
if [[ "$registry" != "crates-io" ]]; then
	index_flags=(--allow-http)
fi
while IFS= read -r predecessor; do
	[[ "$predecessor" != "$crate" ]] || break
	"$PYTHON_BIN" -I -B scripts/release-index-entry.py ${index_flags[@]+"${index_flags[@]}"} "$sparse_index" "$predecessor" "$version" >/dev/null || {
		echo "error: $predecessor@$version is not on the $registry index yet" >&2
		exit 1
	}
done <config/release/publishable-crates.txt

export RUSTUP_TOOLCHAIN="$msrv"
rustc_ver="$(rustc --version)"
[[ "$rustc_ver" == "rustc $msrv "* ]] || {
	echo "error: expected rustc $msrv, got $rustc_ver" >&2
	exit 1
}
cargo_ver="$(cargo --version)"

verify_tmp="$(mktemp -d "${TMPDIR:-/tmp}/recordprims-ci-verify.XXXXXX")"
cleanup() {
	chmod -R u+w "$verify_tmp" 2>/dev/null || true
	rm -rf "$verify_tmp"
}
trap cleanup EXIT

# 1. Assemble the package without executing crate or dependency build code and
#    preserve its pre-verification bytes and SHA-256 in a read-only directory.
CARGO_TARGET_DIR="$verify_tmp/pkg-target" cargo package --no-verify --locked -p "$crate"
assembled="$verify_tmp/pkg-target/package/$crate-$version.crate"
"$PYTHON_BIN" -I -B scripts/release-crates.py vcs-info "$assembled" "$crate" "$version" "$commit" "crates/$crate"
pre_digest="$("$PYTHON_BIN" -I -B -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$assembled")"

mkdir -p "$verify_tmp/ref" "$verify_tmp/work/unpack"
cp "$assembled" "$verify_tmp/ref/$crate-$version.crate"
chmod 0444 "$verify_tmp/ref/$crate-$version.crate"
chmod 0555 "$verify_tmp/ref"
cp "$verify_tmp/ref/$crate-$version.crate" "$verify_tmp/work/$crate-$version.crate"
chmod 0644 "$verify_tmp/work/$crate-$version.crate"

# 2. Extract and verify (compile + test) from that exact packaged archive.
"$PYTHON_BIN" -I -B - "$verify_tmp/ref/$crate-$version.crate" "$verify_tmp/work/unpack" "$crate-$version" <<'PYUNPACK'
import os
import sys
import tarfile

archive_path, dest_dir, expected_prefix = sys.argv[1:4]
with tarfile.open(archive_path, "r:gz") as tf:
    tf.extractall(path=dest_dir, filter="data")
pkg_dir = os.path.join(dest_dir, expected_prefix)
if not os.path.isfile(os.path.join(pkg_dir, "Cargo.toml")):
    raise SystemExit("error: unpacked crate archive has no Cargo.toml")
PYUNPACK

(
	cd "$verify_tmp/work/unpack/$crate-$version"
	CARGO_TARGET_DIR="$verify_tmp/work/target" cargo build --locked --all-targets
	CARGO_TARGET_DIR="$verify_tmp/work/target" cargo test --locked
)

# 3. Confirm neither the protected reference nor the working archive changed
#    across verification before recording or exporting the verified result.
ref_digest="$("$PYTHON_BIN" -I -B -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$verify_tmp/ref/$crate-$version.crate")"
post_digest="$("$PYTHON_BIN" -I -B -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$verify_tmp/work/$crate-$version.crate")"
if [[ "$ref_digest" != "$pre_digest" || "$post_digest" != "$pre_digest" ]]; then
	echo 'error: package archive digest changed across verification' >&2
	exit 1
fi
[[ -z "$(git status --porcelain --untracked-files=all)" ]] || {
	echo 'error: checkout changed during verification' >&2
	exit 1
}

mkdir "$out"
cp "$verify_tmp/ref/$crate-$version.crate" "$out/$crate-$version.crate"
chmod 0644 "$out/$crate-$version.crate"
out_digest="$("$PYTHON_BIN" -I -B -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$out/$crate-$version.crate")"
[[ "$out_digest" == "$pre_digest" ]] || {
	echo 'error: exported package archive digest mismatch' >&2
	exit 1
}
object="$(git rev-parse "refs/tags/$tag")"
"$PYTHON_BIN" -I -B - "$out/$crate.identity.json" "$tag" "$object" "$commit" "$workflow_sha256" "$crate" "$version" "$cargo_ver" "$registry" "$pre_digest" "${GITHUB_RUN_ID:-local}" "${GITHUB_RUN_ATTEMPT:-local}" <<'PY'
import json
import sys

out_path, tag, obj, commit, workflow_sha256, crate, version, cargo_ver, registry, digest, run_id, run_attempt = sys.argv[1:]
with open(out_path, "w", encoding="utf-8") as handle:
    json.dump(
        {
            "format": "recordprims-crate-verification/v0",
            "repository": "3leaps/recordprims",
            "tag": tag,
            "object": obj,
            "commit": commit,
            "workflow_sha256": workflow_sha256,
            "crate": crate,
            "version": version,
            "cargo": cargo_ver,
            "registry": registry,
            "sha256": digest,
            "run_id": run_id,
            "run_attempt": run_attempt,
        },
        handle,
        indent=2,
        sort_keys=True,
    )
    handle.write("\n")
PY
echo "[ok] verified $crate $version package: sha256 $pre_digest"
