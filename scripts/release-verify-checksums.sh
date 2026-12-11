#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Verify SHA256SUMS and SHA512SUMS in a staged release DIR against its files:
# each manifest lists exactly the summed files (release-assets.sh), once each,
# in manifest order; every listed file is present and matches its digest; and
# DIR holds no file that is neither listed nor a manifest, a signature or the
# page body. Digests are checked with the host tool (sha256sum/sha512sum, or
# shasum) and again against the manifests make release-checksums writes.
set -euo pipefail
# shellcheck source=scripts/release-assets.sh
source "$(dirname "$0")/release-assets.sh"
dir="${1:-}"
[[ $# -eq 1 ]] || assets_die 'usage: release-verify-checksums.sh DIR'
release_anchor
release_dir "$dir"
# Trailing slashes off, so listed paths are exactly "$dir/<name>".
while [[ "$dir" == */ && "$dir" != / ]]; do dir="${dir%/}"; done
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

digest_check() {
	local bits="$1" manifest="$2"
	if command -v "sha${bits}sum" >/dev/null 2>&1; then
		(cd "$dir" && "sha${bits}sum" -c "$manifest")
	elif command -v shasum >/dev/null 2>&1; then
		(cd "$dir" && shasum -a "$bits" -c "$manifest")
	else
		assets_die "neither sha${bits}sum nor shasum is available"
	fi
}

release_summed | LC_ALL=C sort >"$scratch/summed"
{
	release_uploaded
	release_notes_name
} | LC_ALL=C sort >"$scratch/known"

# No file in DIR outside the known set (a file present but not listed). The
# listing must succeed, and every name must match a known name exactly.
find "$dir" -mindepth 1 -maxdepth 1 -print0 >"$scratch/present" 2>"$scratch/find.err" || {
	cat "$scratch/find.err" >&2
	assets_die "could not list $dir"
}
while IFS= read -r -d '' path; do
	name="${path#"${dir%/}"/}"
	[[ "$name" != *[[:cntrl:]]* ]] || assets_die "$dir holds a file whose name has a control character"
	grep -Fxq -- "$name" "$scratch/known" || assets_die "$name is present in $dir but not listed in the manifests"
done <"$scratch/present"

failed=0
for bits in 256 512; do
	sums="SHA${bits}SUMS"
	[[ -f "$dir/$sums" && ! -L "$dir/$sums" ]] || assets_die "$sums is missing from $dir"
	hexlen=$((bits / 4))
	# Every line is "<hex digest>  <name>" for a plain file name.
	if LC_ALL=C grep -Evq "^[0-9a-f]{$hexlen}  [A-Za-z0-9._-]+\$" "$dir/$sums"; then
		assets_die "$sums has a malformed line"
	fi
	[[ -z "$(tail -c 1 "$dir/$sums")" ]] || assets_die "$sums does not end in a newline"
	sed 's/^[0-9a-f]*  //' "$dir/$sums" >"$scratch/listed"
	dup="$(LC_ALL=C sort "$scratch/listed" | uniq -d)"
	[[ -z "$dup" ]] || assets_die "$sums lists $dup more than once"
	while IFS= read -r name; do
		grep -Fxq -- "$name" "$scratch/listed" || assets_die "$name is not listed in $sums"
		[[ -f "$dir/$name" && ! -L "$dir/$name" ]] || assets_die "$name is listed in $sums but missing from $dir"
	done <"$scratch/summed"
	while IFS= read -r name; do
		grep -Fxq -- "$name" "$scratch/summed" || assets_die "$sums lists $name, which is not a release file"
	done <"$scratch/listed"
	if ! digest_check "$bits" "$sums" >"$scratch/check.out" 2>&1; then
		grep -v ': OK$' "$scratch/check.out" >&2 || true
		echo "error: $sums does not match the files in $dir" >&2
		failed=1
		continue
	fi
	release_manifest "sha$bits" "$dir" >"$scratch/manifest"
	cmp -s "$scratch/manifest" "$dir/$sums" || {
		echo "error: $sums is not in manifest order" >&2
		failed=1
	}
done
[[ "$failed" == 0 ]] || exit 1
echo "[ok] SHA256SUMS and SHA512SUMS match the files in $dir"
