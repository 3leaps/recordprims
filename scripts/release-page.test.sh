#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# The release page: staging binds to the ceremony anchor; the source archive
# comes from the one successful release run (or, for a tag cut before the
# workflow existed, a local backfill that is refused for any other tag); the
# public files and notes are the tagged blobs; signatures must come from the
# committed keys; the draft is created once with every asset and published
# only while it still holds the verified bytes, and must then be immutable.
# GitHub is an offline stub; the published-tag check is stubbed to the
# anchor comparison (it has its own controls).
set -euo pipefail
# shellcheck source=scripts/release-test-fixture.sh
source "$(dirname "$0")/release-test-fixture.sh"
decernor="$(fixture_decernor)"
repo="$fixture_dir/repo"
read -r primary subkey < <(fixture_keys "$fixture_dir/gpg")
read -r _ other_subkey < <(fixture_keys "$fixture_dir/gpg-other")
minisign -G -W -p "$fixture_dir/minisign.pub" -s "$fixture_dir/minisign.key" >/dev/null 2>&1
minisign -G -W -p "$fixture_dir/other.pub" -s "$fixture_dir/other.key" >/dev/null 2>&1

fixture_repo "$repo" 0.1.0
for script in release-assets.sh release-run.sh release-find-run.sh release-stage.sh release-sign.sh release-verify-assets.sh release-verify-checksums.sh release-page.sh; do
	cp "$fixture_root/scripts/$script" "$repo/scripts/"
done
cat >"$repo/scripts/release-verify-published-tag.sh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
[[ "$(git rev-parse "refs/tags/$RECORDPRIMS_RELEASE_TAG")" == "$RECORDPRIMS_EXPECTED_TAG_OBJECT" &&
	"$(git rev-parse "refs/tags/$RECORDPRIMS_RELEASE_TAG^{commit}")" == "$RECORDPRIMS_EXPECTED_COMMIT" ]] || {
	echo 'error: published tag differs from the anchor (stub)' >&2
	exit 1
}
SH
chmod +x "$repo/scripts/release-verify-published-tag.sh"
gpg --homedir "$fixture_dir/gpg" --batch --armor --export-options export-minimal --export "$subkey!" \
	>"$repo/docs/security/release-signing-keys.asc"
cp "$fixture_dir/minisign.pub" "$repo/docs/security/recordprims-minisign.pub"
printf '%s\n' "$subkey" >"$repo/config/release/signing-subkey.txt"
printf 'apache\n' >"$repo/LICENSE-APACHE"
printf 'mit\n' >"$repo/LICENSE-MIT"
printf 'notice\n' >"$repo/NOTICE"
mkdir -p "$repo/docs/releases"
printf '# v0.1.0\n\nFirst.\n' >"$repo/docs/releases/v0.1.0.md"
# The first release predates the release workflow.
rm -rf "$repo/.github"
fixture_commit "$repo" pins
RECORDPRIMS_DECERNOR_BIN="$decernor" RECORDPRIMS_ANCHOR_COMMIT=HEAD "$repo/scripts/release-insert-anchors.sh" >/dev/null
fixture_commit "$repo" anchors
GIT_COMMITTER_NAME=fixture git -C "$repo" tag -a -m 'recordprims 0.1.0' v0.1.0

anchor() {
	local tag="$1"
	printf 'tag=%s\nobject=%s\ncommit=%s\n' "$tag" "$(git -C "$repo" rev-parse "refs/tags/$tag")" \
		"$(git -C "$repo" rev-parse "refs/tags/$tag^{commit}")" >"$fixture_dir/$tag.anchor"
}
anchor v0.1.0

# Offline GitHub.
store="$fixture_dir/github"
mkdir -p "$store/releases" "$fixture_dir/bin"
printf '[]\n' >"$store/runs.json"
printf '#!/bin/sh\nexec python3 -I -B "%s" "$@"\n' "$fixture_root/scripts/release-page-gh-stub.py" >"$fixture_dir/bin/gh"
chmod +x "$fixture_dir/bin/gh"
export PATH="$fixture_dir/bin:$PATH" GH_STUB_STORE="$store"
unset GH_HOST GH_REPO GH_ENTERPRISE_TOKEN GITHUB_ENTERPRISE_TOKEN

run() {
	local tag="$1"
	shift
	(cd "$repo" && env RECORDPRIMS_RELEASE_TAG="$tag" RECORDPRIMS_RELEASE_ANCHOR_FILE="$fixture_dir/$tag.anchor" "$@")
}
stage() { run "$1" ./scripts/release-stage.sh "$2" "$3"; }
sign() {
	run "$1" env RECORDPRIMS_MINISIGN_KEY="${4:-$fixture_dir/minisign.key}" RECORDPRIMS_PGP_KEY_ID="${3:-$subkey}!" \
		RECORDPRIMS_GPG_HOMEDIR="$fixture_dir/gpg" ./scripts/release-sign.sh "$2"
}
verify() { run "$1" ./scripts/release-verify-assets.sh "$2"; }
page() { run "$@"; }

# Anchor binding: required, well formed, for this tag, and matching the local tag.
dist="$fixture_dir/dist-v0.1.0"
expect_fail_with 'recorded ceremony anchor' run v0.1.0 env RECORDPRIMS_RELEASE_ANCHOR_FILE=relative ./scripts/release-stage.sh public "$dist"
printf 'tag=v0.1.0\n' >"$fixture_dir/bad.anchor"
expect_fail_with 'anchor is malformed' run v0.1.0 env RECORDPRIMS_RELEASE_ANCHOR_FILE="$fixture_dir/bad.anchor" ./scripts/release-stage.sh public "$dist"
expect_fail_with 'names another tag' run v0.2.0 env RECORDPRIMS_RELEASE_ANCHOR_FILE="$fixture_dir/v0.1.0.anchor" ./scripts/release-stage.sh public "$dist"

# A release cut before the workflow existed is built locally, only on request.
expect_fail_with 'set RECORDPRIMS_RELEASE_BACKFILL=1' stage v0.1.0 download "$dist"
run v0.1.0 env RECORDPRIMS_RELEASE_BACKFILL=1 ./scripts/release-stage.sh download "$dist" >/dev/null
expect_fail_with 'must be empty' run v0.1.0 env RECORDPRIMS_RELEASE_BACKFILL=1 ./scripts/release-stage.sh download "$dist"
stage v0.1.0 public "$dist" >/dev/null
expect_fail_with 'already staged' stage v0.1.0 public "$dist"
stage v0.1.0 checksums "$dist" >/dev/null
expect_fail_with 'already exists' stage v0.1.0 checksums "$dist"
grep -q '  recordprims-0.1.0-src.tar.gz$' "$dist/SHA256SUMS"
[[ "$(wc -l <"$dist/SHA512SUMS")" -eq 7 ]]

# release-verify-checksums: both manifests list exactly the staged files, each
# present and matching; nothing else is staged beside them.
checksums() { run v0.1.0 ./scripts/release-verify-checksums.sh "$dist"; }
checksums >/dev/null
run v0.1.0 ./scripts/release-verify-checksums.sh "$dist/" >/dev/null
run v0.1.0 ./scripts/release-verify-checksums.sh "$dist//" >/dev/null
if command -v shasum >/dev/null 2>&1; then
	mkdir -p "$fixture_dir/shabin"
	for bits in 256 512; do
		printf '#!/bin/sh\nexec shasum -a %s "$@"\n' "$bits" >"$fixture_dir/shabin/sha${bits}sum"
		chmod +x "$fixture_dir/shabin/sha${bits}sum"
	done
	PATH="$fixture_dir/shabin:$PATH" checksums >/dev/null
	printf 'x' >>"$dist/NOTICE"
	PATH="$fixture_dir/shabin:$PATH" expect_fail_with 'SHA256SUMS does not match the files' checksums
	printf 'notice\n' >"$dist/NOTICE"
fi
manifest_case() {
	local sums="$1" pattern="$2" edit="$3"
	cp "$dist/$sums" "$fixture_dir/saved"
	"$edit" "$dist/$sums"
	expect_fail_with "$pattern" checksums
	cp "$fixture_dir/saved" "$dist/$sums"
}
drop_notice() { grep -v '  NOTICE$' "$fixture_dir/saved" >"$1"; }
dup_notice() { grep '  NOTICE$' "$fixture_dir/saved" | cat "$fixture_dir/saved" - >"$1"; }
extra_line() { grep '  NOTICE$' "$fixture_dir/saved" | sed 's/NOTICE$/EXTRA/' | cat "$fixture_dir/saved" - >"$1"; }
bad_line() { printf 'nothex  NOTICE\n' | cat "$fixture_dir/saved" - >"$1"; }
flip_digest() { awk 'NR == 1 { c = substr($0, 1, 1); $0 = (c == "0" ? "1" : "0") substr($0, 2) } { print }' "$fixture_dir/saved" >"$1"; }
reorder() { head -n 1 "$fixture_dir/saved" | cat <(tail -n +2 "$fixture_dir/saved") - >"$1"; }
manifest_case SHA256SUMS 'NOTICE is not listed in SHA256SUMS' drop_notice
manifest_case SHA512SUMS 'lists NOTICE more than once' dup_notice
manifest_case SHA256SUMS 'lists EXTRA, which is not a release file' extra_line
manifest_case SHA512SUMS 'SHA512SUMS has a malformed line' bad_line
manifest_case SHA256SUMS 'SHA256SUMS does not match the files' flip_digest
manifest_case SHA512SUMS 'SHA512SUMS is not in manifest order' reorder
printf 'x' >>"$dist/LICENSE-MIT"
expect_fail_with 'LICENSE-MIT: FAILED' checksums
grep -q 'SHA512SUMS does not match the files' "$fixture_dir/last.out"
printf 'mit\n' >"$dist/LICENSE-MIT"
mv "$dist/NOTICE" "$fixture_dir/saved"
expect_fail_with 'NOTICE is listed in SHA256SUMS but missing' checksums
mv "$fixture_dir/saved" "$dist/NOTICE"
touch "$dist/stray.tar.gz"
expect_fail_with 'stray.tar.gz is present in .* but not listed' checksums
rm "$dist/stray.tar.gz"
# A name that holds a newline is refused whole, not read as two known names.
touch "$dist/"$'NOTICE\nLICENSE-MIT'
expect_fail_with 'name has a control character' checksums
rm "$dist/"$'NOTICE\nLICENSE-MIT'
# A directory that cannot be listed is refused, even with valid manifests.
if [[ "$(id -u)" != 0 ]]; then
	touch "$dist/stray.tar.gz"
	trap 'chmod 755 "$dist" 2>/dev/null || true; fixture_cleanup' EXIT
	chmod 0111 "$dist"
	expect_fail_with 'could not list' checksums
	chmod 755 "$dist"
	trap fixture_cleanup EXIT
	rm "$dist/stray.tar.gz"
fi
mv "$dist/SHA512SUMS" "$fixture_dir/saved"
expect_fail_with 'SHA512SUMS is missing' checksums
mv "$fixture_dir/saved" "$dist/SHA512SUMS"
checksums >/dev/null

# Signing needs the committed subkey and a set that passes every unsigned
# check first; a stale manifest is refused before any signature is written.
no_signatures() {
	! find "$dist" -name '*.minisig' -o -name '*.asc' | grep -v -q release-signing-keys &&
		[[ -z "$(find "$(dirname "$dist")" -maxdepth 1 -name "$(basename "$dist").*")" ]]
}
expect_fail_with 'committed signing subkey followed by !' sign v0.1.0 "$dist" "$other_subkey"
cp "$dist/SHA256SUMS" "$fixture_dir/saved"
sed 's/^[0-9a-f]/0/' "$fixture_dir/saved" >"$dist/SHA256SUMS"
expect_fail_with 'SHA256SUMS does not match' sign v0.1.0 "$dist"
no_signatures
cp "$fixture_dir/saved" "$dist/SHA256SUMS"
# An interrupted signer (OpenPGP fails after minisign signed) leaves nothing
# behind, and a retry succeeds.
real_gpg="$(command -v gpg)"
mkdir -p "$fixture_dir/failbin"
# shellcheck disable=SC2016 # The single-quoted text is the stub's own script.
printf '#!/bin/sh\nfor a in "$@"; do [ "$a" = --detach-sign ] && exit 1; done\nexec "%s" "$@"\n' "$real_gpg" \
	>"$fixture_dir/failbin/gpg"
chmod +x "$fixture_dir/failbin/gpg"
sign_interrupted() { PATH="$fixture_dir/failbin:$PATH" sign v0.1.0 "$dist"; }
expect_fail sign_interrupted
no_signatures
# Promotion replaces the set with two renames. A failure at the first leaves
# the unsigned set in place; a failure at the second leaves it in
# DIR.unsigned, which the next run detects and names the recovery for.
real_mv="$(command -v mv)"
mvstub() {
	mkdir -p "$fixture_dir/mvbin"
	# shellcheck disable=SC2016 # The single-quoted text is the stub's own script.
	printf '#!/bin/sh\ncase "$1" in %s) exit 1 ;; esac\nexec "%s" "$@"\n' "$1" "$real_mv" >"$fixture_dir/mvbin/mv"
	chmod +x "$fixture_dir/mvbin/mv"
}
sign_mv_fails() { PATH="$fixture_dir/mvbin:$PATH" sign v0.1.0 "$dist"; }
mvstub "'$dist'"
expect_fail sign_mv_fails
[[ -d "$dist" && ! -e "$dist.unsigned" ]]
no_signatures
mvstub '*.signing.*'
expect_fail sign_mv_fails
[[ ! -e "$dist" && -d "$dist.unsigned" ]]
expect_fail_with "rename $dist.unsigned to $dist" sign v0.1.0 "$dist"
mv "$dist.unsigned" "$dist"
no_signatures
mkdir "$dist.unsigned"
expect_fail_with 'run make release-verify on' sign v0.1.0 "$dist"
rmdir "$dist.unsigned"
sign_out="$fixture_dir/sign.out"
sign v0.1.0 "$dist" >"$sign_out" 2>&1
grep -Fq '=== Minisign Signatures ===' "$sign_out"
grep -Fq "minisign prompts 'Password:' once per manifest (SHA256SUMS, then SHA512SUMS)" "$sign_out"
grep -Fq '[1/2] Signing SHA256SUMS with minisign...' "$sign_out"
grep -Fq '[2/2] Signing SHA512SUMS with minisign...' "$sign_out"
grep -Fq '=== OpenPGP Signatures ===' "$sign_out"
assert_no_secret_paths() {
	if grep -Fq "$fixture_dir/minisign.key" "$1" || grep -Fq "$fixture_dir/gpg" "$1"; then
		echo 'error: signing output leaked a secret key or homedir path' >&2
		return 1
	fi
}
assert_no_secret_paths "$sign_out"
printf '%s\n' "$fixture_dir/minisign.key" >"$fixture_dir/leak-key.out"
expect_fail assert_no_secret_paths "$fixture_dir/leak-key.out"
printf '%s\n' "$fixture_dir/gpg" >"$fixture_dir/leak-gpg.out"
expect_fail assert_no_secret_paths "$fixture_dir/leak-gpg.out"
rm -f "$fixture_dir/leak-key.out" "$fixture_dir/leak-gpg.out"
[[ -z "$(find "$(dirname "$dist")" -maxdepth 1 -name "$(basename "$dist").*")" ]]
verify v0.1.0 "$dist" >/dev/null
expect_fail_with 'does not hold exactly the release assets' sign v0.1.0 "$dist"
run v0.1.0 env RECORDPRIMS_GPG_SIGNING_FINGERPRINT="$primary" ./scripts/release-verify-assets.sh "$dist" >/dev/null
expect_fail_with 'not the approved primary' run v0.1.0 env RECORDPRIMS_GPG_SIGNING_FINGERPRINT="${primary//?/A}" \
	./scripts/release-verify-assets.sh "$dist"

# Tampering of any kind is refused.
tamper() {
	local file="$1" pattern="$2" saved="$fixture_dir/saved"
	cp "$dist/$file" "$saved"
	printf 'x' >>"$dist/$file"
	expect_fail_with "$pattern" verify v0.1.0 "$dist"
	cp "$saved" "$dist/$file"
}
tamper NOTICE 'NOTICE differs'
tamper release-notes.md 'page body differs'
tamper SHA256SUMS 'SHA256SUMS does not match'
cp "$dist/recordprims-0.1.0-src.tar.gz" "$fixture_dir/saved"
git -C "$repo" archive --format=tar.gz --prefix=recordprims-0.1.0/ -o "$dist/recordprims-0.1.0-src.tar.gz" HEAD~1
expect_fail_with 'does not hold exactly the anchored commit' verify v0.1.0 "$dist"
cp "$fixture_dir/saved" "$dist/recordprims-0.1.0-src.tar.gz"
touch "$dist/extra"
expect_fail_with 'does not hold exactly the release assets' verify v0.1.0 "$dist"
rm "$dist/extra"
# Signatures by other keys: a valid OpenPGP signature by another key, and a
# valid minisign signature by another key.
mv "$dist/SHA256SUMS.asc" "$fixture_dir/saved"
gpg --homedir "$fixture_dir/gpg-other" --batch --local-user "$other_subkey!" --armor --detach-sign \
	--output "$dist/SHA256SUMS.asc" "$dist/SHA256SUMS" 2>/dev/null
expect_fail_with 'asc does not verify|not signed by the committed signing subkey' verify v0.1.0 "$dist"
mv "$fixture_dir/saved" "$dist/SHA256SUMS.asc"
mv "$dist/SHA512SUMS.minisig" "$fixture_dir/saved"
minisign -S -s "$fixture_dir/other.key" -m "$dist/SHA512SUMS" -x "$dist/SHA512SUMS.minisig" >/dev/null 2>&1
expect_fail_with 'minisig does not verify' verify v0.1.0 "$dist"
mv "$fixture_dir/saved" "$dist/SHA512SUMS.minisig"
verify v0.1.0 "$dist" >/dev/null

# Draft once with every asset; publish only the verified bytes; require immutable.
# An upload that stops partway leaves a partial draft: draft is then blocked,
# publish refuses it, and recover-draft (exact id) completes it.
expect_fail_with 'creating the draft failed' page v0.1.0 env GH_STUB_FAIL_AFTER=5 ./scripts/release-page.sh draft "$dist"
expect_fail_with 'already exists' page v0.1.0 ./scripts/release-page.sh draft "$dist"
expect_fail_with 'assets differ from the staged set' page v0.1.0 ./scripts/release-page.sh publish "$dist"
recover() { page v0.1.0 env RECORDPRIMS_RELEASE_DRAFT_ID="$1" RECORDPRIMS_RELEASE_DRAFT_ACTION="$2" ./scripts/release-page.sh recover-draft "$dist"; }
expect_fail_with 'not the only release' recover 999 upload
expect_fail_with 'must be delete or upload' recover 1000 keep
recover 1000 upload >/dev/null
[[ "$(grep -c '^release create' "$store/calls.log")" -eq 1 ]]
expect_fail_with 'no published release' page v0.1.0 ./scripts/release-page.sh verify-published
# With immutable releases disabled, publish refuses and the draft stays a draft.
expect_fail_with 'immutable releases must be enabled' page v0.1.0 env GH_STUB_IMMUTABLE_OFF=1 ./scripts/release-page.sh publish "$dist"
grep -q '"draft": true' "$store/releases/1000/meta.json"
if grep -q 'PATCH' "$store/calls.log"; then
	echo 'error: publish was attempted with immutable releases disabled' >&2
	exit 1
fi
remote_asset="$store/releases/1000/assets/NOTICE"
cp "$remote_asset" "$fixture_dir/saved"
printf 'swap' >"$remote_asset"
expect_fail_with 'remote NOTICE differs' page v0.1.0 ./scripts/release-page.sh publish "$dist"
cp "$fixture_dir/saved" "$remote_asset"
page v0.1.0 ./scripts/release-page.sh publish "$dist" >/dev/null
page v0.1.0 ./scripts/release-page.sh verify-published >/dev/null
expect_fail_with 'exactly one draft' page v0.1.0 ./scripts/release-page.sh publish "$dist"

# A release that carries the workflow takes its archive from the one
# successful run, whose identity must be the anchor; a backfill is refused.
printf 'on:\n  push:\n    tags: [v*]\npermissions:\n  contents: read\njobs: {}\n' >"$repo/release.yml.tmp"
mkdir -p "$repo/.github/workflows"
mv "$repo/release.yml.tmp" "$repo/.github/workflows/release.yml"
printf '# v0.2.0\n' >"$repo/docs/releases/v0.2.0.md"
fixture_commit "$repo" workflow
GIT_COMMITTER_NAME=fixture git -C "$repo" tag -a -m 'recordprims 0.2.0' v0.2.0
anchor v0.2.0
commit="$(git -C "$repo" rev-parse HEAD)"
object="$(git -C "$repo" rev-parse refs/tags/v0.2.0)"
artifacts="$store/artifacts/77"
mkdir -p "$artifacts/release-identity" "$artifacts/source"
printf '{"tag":"v0.2.0","object":"%s","commit":"%s"}\n' "$object" "$commit" >"$artifacts/release-identity/release-identity.json"
git -C "$repo" archive --format=tar.gz --prefix=recordprims-0.2.0/ -o "$artifacts/source/recordprims-0.2.0-src.tar.gz" "$commit"
dist2="$fixture_dir/dist-v0.2.0"
expect_fail_with 'exactly one successful release.yml run' stage v0.2.0 download "$dist2"
expect_fail_with 'exactly one successful release.yml run for v0.2.0 at [0-9a-f]{40}, found 0' run v0.2.0 ./scripts/release-find-run.sh
printf '[{"databaseId":77,"headSha":"%s","headBranch":"v0.2.0","status":"completed","conclusion":"success"},{"databaseId":76,"headSha":"%s","headBranch":"v0.2.0","status":"completed","conclusion":"failure"},{"databaseId":75,"headSha":"%s","headBranch":"v0.1.0","status":"completed","conclusion":"success"}]\n' \
	"$commit" "$commit" 0000000000000000000000000000000000000000 >"$store/runs.json"
rm -rf "$dist2"
expect_fail_with 'comes from CI, not a local backfill' run v0.2.0 env RECORDPRIMS_RELEASE_BACKFILL=1 ./scripts/release-stage.sh download "$dist2"
rm -rf "$dist2"
expect_fail_with 'not a successful release run' run v0.2.0 env RECORDPRIMS_RELEASE_RUN_ID=76 ./scripts/release-stage.sh download "$dist2"
rm -rf "$dist2"
# release-find-run prints the one successful run and its attempt; a pinned
# run must be for this tag and commit, at the pinned attempt when given.
run v0.2.0 ./scripts/release-find-run.sh >"$fixture_dir/find-run.out" 2>/dev/null
[[ "$(cat "$fixture_dir/find-run.out")" == $'export RECORDPRIMS_RELEASE_RUN_ID=77\nexport RECORDPRIMS_RELEASE_RUN_ATTEMPT=1' ]]
run v0.2.0 env RECORDPRIMS_RELEASE_RUN_ID=12 RECORDPRIMS_RELEASE_RUN_ATTEMPT=9 ./scripts/release-find-run.sh >"$fixture_dir/find-run.out" 2>/dev/null
grep -qx 'export RECORDPRIMS_RELEASE_RUN_ID=77' "$fixture_dir/find-run.out"
expect_fail_with 'is at attempt 1, not RECORDPRIMS_RELEASE_RUN_ATTEMPT=2' \
	run v0.2.0 env RECORDPRIMS_RELEASE_RUN_ID=77 RECORDPRIMS_RELEASE_RUN_ATTEMPT=2 ./scripts/release-stage.sh download "$dist2"
rm -rf "$dist2"
expect_fail_with 'needs RECORDPRIMS_RELEASE_RUN_ID' \
	run v0.2.0 env RECORDPRIMS_RELEASE_RUN_ATTEMPT=1 ./scripts/release-stage.sh download "$dist2"
rm -rf "$dist2"
expect_fail_with 'run 75 belongs to v0.1.0 at 0{40}, not v0.2.0' \
	run v0.2.0 env RECORDPRIMS_RELEASE_RUN_ID=75 ./scripts/release-stage.sh download "$dist2"
grep -q 'unset RECORDPRIMS_RELEASE_RUN_ID' "$fixture_dir/last.out"
grep -q 'make release-find-run' "$fixture_dir/last.out"
rm -rf "$dist2"
# The attempt must be reported as a positive integer; a pinned attempt above 1
# is honored; a re-run that starts during the download is refused.
cp "$store/runs.json" "$fixture_dir/runs.saved"
set_attempt() { jq --argjson a "$1" 'map(if .databaseId == 77 then .attempt = $a else . end)' "$fixture_dir/runs.saved" >"$store/runs.json"; }
for bad in '"absent"' null 0 -1 1.5 '"2"'; do
	set_attempt "$bad"
	expect_fail_with 'reports no valid attempt' stage v0.2.0 download "$dist2"
	rm -rf "$dist2"
	expect_fail_with 'reports no valid attempt' run v0.2.0 ./scripts/release-find-run.sh
done
set_attempt 2
run v0.2.0 ./scripts/release-find-run.sh >"$fixture_dir/find-run.out" 2>/dev/null
grep -qx 'export RECORDPRIMS_RELEASE_RUN_ATTEMPT=2' "$fixture_dir/find-run.out"
run v0.2.0 env RECORDPRIMS_RELEASE_RUN_ID=77 RECORDPRIMS_RELEASE_RUN_ATTEMPT=2 ./scripts/release-stage.sh download "$dist2" >/dev/null
rm -rf "$dist2"
expect_fail_with 'is at attempt 2, not RECORDPRIMS_RELEASE_RUN_ATTEMPT=1' \
	run v0.2.0 env RECORDPRIMS_RELEASE_RUN_ID=77 RECORDPRIMS_RELEASE_RUN_ATTEMPT=1 ./scripts/release-stage.sh download "$dist2"
rm -rf "$dist2"
expect_fail_with 'run 77 attempt changed during download' \
	run v0.2.0 env GH_STUB_RERUN_ON_DOWNLOAD=1 RECORDPRIMS_RELEASE_RUN_ID=77 RECORDPRIMS_RELEASE_RUN_ATTEMPT=2 \
	./scripts/release-stage.sh download "$dist2"
rm -rf "$dist2"
expect_fail_with 'run 77 attempt changed during download' run v0.2.0 env GH_STUB_RERUN_ON_DOWNLOAD=1 ./scripts/release-stage.sh download "$dist2"
rm -rf "$dist2"
cp "$fixture_dir/runs.saved" "$store/runs.json"
printf '{"tag":"v0.2.0","object":"%s","commit":"%s"}\n' "$object" "$(git -C "$repo" rev-parse HEAD~1)" \
	>"$artifacts/release-identity/release-identity.json"
expect_fail_with 'CI release identity differs' stage v0.2.0 download "$dist2"
rm -rf "$dist2"
printf '{"tag":"v0.2.0","object":"%s","commit":"%s"}\n' "$object" "$commit" >"$artifacts/release-identity/release-identity.json"
git -C "$repo" archive --format=tar.gz --prefix=recordprims-0.2.0/ -o "$artifacts/source/recordprims-0.2.0-src.tar.gz" HEAD~1
expect_fail_with 'does not hold exactly the anchored commit' stage v0.2.0 download "$dist2"
rm -rf "$dist2"
git -C "$repo" archive --format=tar.gz --prefix=recordprims-0.2.0/ -o "$artifacts/source/recordprims-0.2.0-src.tar.gz" "$commit"
stage v0.2.0 download "$dist2" >/dev/null
cmp -s "$dist2/recordprims-0.2.0-src.tar.gz" "$artifacts/source/recordprims-0.2.0-src.tar.gz"
stage v0.2.0 public "$dist2" >/dev/null
stage v0.2.0 checksums "$dist2" >/dev/null
sign v0.2.0 "$dist2" >/dev/null 2>&1

# A release that GitHub does not report immutable after publishing is refused.
# A failed upload can also leave a zero-byte `starter` asset (HTTP 502).
# Publish refuses such a draft; recover-draft deletes the whole draft, or
# deletes the starter asset by its id and uploads the missing assets.
partial_id() { basename "$(dirname "$(grep -l '"v0.2.0"' "$store"/releases/*/meta.json)")"; }
recover2() {
	page v0.2.0 env RECORDPRIMS_RELEASE_DRAFT_ID="$(partial_id)" RECORDPRIMS_RELEASE_DRAFT_ACTION="$1" \
		./scripts/release-page.sh recover-draft "$dist2"
}
expect_fail_with 'creating the draft failed' page v0.2.0 env GH_STUB_FAIL_AFTER=3 GH_STUB_STARTER=1 ./scripts/release-page.sh draft "$dist2"
grep -q '\[' "$store/releases/$(partial_id)/starter.json"
expect_fail_with 'incomplete \(starter\) asset' page v0.2.0 ./scripts/release-page.sh publish "$dist2"
partial="$(partial_id)"
recover2 delete >/dev/null
[[ ! -e "$store/releases/$partial" ]]
expect_fail_with 'creating the draft failed' page v0.2.0 env GH_STUB_FAIL_AFTER=3 GH_STUB_STARTER=1 ./scripts/release-page.sh draft "$dist2"
recover2 upload >/dev/null
grep -q 'releases/assets/' "$store/calls.log"
[[ "$(cat "$store/releases/$(partial_id)/starter.json")" == '[]' ]]
# The completed draft is still the one to publish; start again from a clean
# draft for the readback-retry and immutability controls below.
recover2 delete >/dev/null
# Bounded post-create readback retry: eventual-consistency lag (0 results on
# initial readback) retries within budget, fails closed when budget is
# exhausted, and fails closed immediately (no retries) on malformed payloads.
printf '{}' >"$store/bad-releases-next.txt"
expect_fail_with 'could not list releases' page v0.2.0 ./scripts/release-page.sh draft "$dist2"
# Zero-byte and whitespace-only preflight responses fail closed without creating a draft.
: >"$store/bad-releases-next.txt"
calls_before="$(grep -c 'release create' "$store/calls.log" || true)"
expect_fail_with 'could not list releases' page v0.2.0 ./scripts/release-page.sh draft "$dist2"
[[ "$(grep -c 'release create' "$store/calls.log" || true)" -eq "$calls_before" ]]
printf '   \n\t\n' >"$store/bad-releases-next.txt"
expect_fail_with 'could not list releases' page v0.2.0 ./scripts/release-page.sh draft "$dist2"
[[ "$(grep -c 'release create' "$store/calls.log" || true)" -eq "$calls_before" ]]
expect_fail_with 'expected exactly one draft' page v0.2.0 env GH_STUB_READBACK_LAG=3 \
	RECORDPRIMS_RELEASE_READBACK_ATTEMPTS=2 RECORDPRIMS_RELEASE_READBACK_BACKOFF_MS=0 \
	./scripts/release-page.sh draft "$dist2"
rm -f "$store/readback-lag.json"
recover2 delete >/dev/null
# Default 6-attempt schedule sleeps 1000, 2000, 4000, 8000, 8000 ms (capped at 8x backoff).
sleep_spy="$fixture_dir/python-sleep-spy"
sleep_log="$fixture_dir/sleep.log"
cat >"$sleep_spy" <<EOF
#!/usr/bin/env bash
if [[ "\$*" == *"time.sleep"* ]]; then
	printf '%s\n' "\${!#}" >>"$sleep_log"
	exit 0
fi
exec "${PYTHON:-python3}" "\$@"
EOF
chmod +x "$sleep_spy"
: >"$sleep_log"
expect_fail_with 'expected exactly one draft' page v0.2.0 env PYTHON="$sleep_spy" GH_STUB_READBACK_LAG=9 \
	./scripts/release-page.sh draft "$dist2"
[[ "$(tr '\n' ',' <"$sleep_log")" == '1000,2000,4000,8000,8000,' ]]
rm -f "$store/readback-lag.json"
recover2 delete >/dev/null
calls_before="$(grep -c 'releases?per_page=100' "$store/calls.log")"
page v0.2.0 env GH_STUB_READBACK_LAG=2 \
	RECORDPRIMS_RELEASE_READBACK_ATTEMPTS=3 RECORDPRIMS_RELEASE_READBACK_BACKOFF_MS=0 \
	./scripts/release-page.sh draft "$dist2" >/dev/null
calls_after="$(grep -c 'releases?per_page=100' "$store/calls.log")"
# 1 preflight list + 2 empty readbacks + 1 populated readback = 4 list calls.
[[ "$((calls_after - calls_before))" -eq 4 ]]
recover2 delete >/dev/null
# Malformed, zero-byte, and whitespace-only post-create readback payloads fail closed on attempt 1 with zero retries.
for bad_payload in '[[null]]' '' $'  \n'; do
	calls_before="$(grep -c 'releases?per_page=100' "$store/calls.log")"
	expect_fail_with 'could not read back releases' page v0.2.0 env GH_STUB_BAD_POST_CREATE_JSON="$bad_payload" \
		RECORDPRIMS_RELEASE_READBACK_ATTEMPTS=4 RECORDPRIMS_RELEASE_READBACK_BACKOFF_MS=0 \
		./scripts/release-page.sh draft "$dist2"
	calls_after="$(grep -c 'releases?per_page=100' "$store/calls.log")"
	# 1 preflight list + 1 malformed post-create readback (zero retries) = 2 list calls.
	[[ "$((calls_after - calls_before))" -eq 2 ]]
	recover2 delete >/dev/null
done
page v0.2.0 ./scripts/release-page.sh draft "$dist2" >/dev/null
expect_fail_with 'not reported immutable' page v0.2.0 env GH_STUB_MUTABLE=1 ./scripts/release-page.sh publish "$dist2"
expect_fail_with 'not published and immutable' page v0.2.0 ./scripts/release-page.sh verify-published

# A local tag that moved away from the anchor stops every step.
GIT_COMMITTER_NAME=fixture git -C "$repo" tag -f -a -m 'moved' v0.1.0 HEAD >/dev/null
# Signing re-verifies the published tag against the anchor, and the local tag
# check refuses a moved tag.
expect_fail_with 'published tag differs from the anchor' sign v0.1.0 "$dist"
expect_fail_with 'local v0.1.0 is not the anchored tag' run v0.1.0 bash -c 'source scripts/release-assets.sh; release_anchor; release_anchor_local'

# release-clean removes staged dist/release and dist/crates while preserving
# durable attempt journals in dist/crate-outcomes, even when Make staging
# variables are overridden on the command line.
clean_repo="$fixture_dir/clean-repo"
mkdir -p "$clean_repo/dist/release/v0.1.2" "$clean_repo/dist/crates" "$clean_repo/dist/crate-outcomes" "$clean_repo/keep-external"
cp "$fixture_root/Makefile" "$clean_repo/Makefile"
printf 'staged\n' >"$clean_repo/dist/release/v0.1.2/asset"
printf 'staged\n' >"$clean_repo/dist/crates/recordprims.identity.json"
printf 'keep\n' >"$clean_repo/keep-external/sentinel"
printf '{"status":"complete"}\n' >"$clean_repo/dist/crate-outcomes/crates-io-recordprims-0.1.2.outcome.json"
env -u RELEASE_TAG make -s -C "$clean_repo" release-clean \
	DIST_CRATES="$clean_repo/dist/crate-outcomes" \
	DIST_RELEASE_ROOT="$clean_repo/keep-external" \
	RECORDPRIMS_RELEASE_DIR="$clean_repo/keep-external"
[[ ! -e "$clean_repo/dist/release" && ! -e "$clean_repo/dist/crates" ]]
[[ -f "$clean_repo/dist/crate-outcomes/crates-io-recordprims-0.1.2.outcome.json" ]]
[[ -f "$clean_repo/keep-external/sentinel" ]]

echo '[ok] release page: anchor binding, CI archive or one-time backfill, tagged public files and notes, committed-key signatures, tamper refusals, one draft with every asset, publish of verified bytes only, immutable required'
