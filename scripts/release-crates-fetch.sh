#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Fetch one crate's CI verification (the verified package, its record, and its
# GitHub Actions artifact identity/digest binding) from the exact successful
# release.yml run at the anchored commit into the records directory.
#
# Usage: release-crates-fetch.sh TAG CRATE [RECORDS_DIR]
#
# The run is RECORDPRIMS_RELEASE_RUN_ID when set (RECORDPRIMS_CRATE_RUN_ID is
# also accepted; when both are set they must name the same run), else the one
# successful run found. RECORDPRIMS_RELEASE_RUN_ATTEMPT, when set, must equal
# the run's current attempt. make release-find-run prints both values.
set -euo pipefail
die() {
	echo "error: $*" >&2
	exit 1
}
PYTHON_BIN="${PYTHON:-python3}"
root="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "$root"
export RECORDPRIMS_RELEASE_TAG="${1:?canonical tag required}"
crate="${2:?crate required}"
dest="${3:-dist/crates}"
# shellcheck source=scripts/release-assets.sh
source "$root/scripts/release-assets.sh"
# shellcheck source=scripts/release-gh.sh
source "$root/scripts/release-gh.sh"

release_anchor
tag="$anchor_tag"
version="$anchor_version"
grep -Fxq -- "$crate" config/release/publishable-crates.txt || die "$crate is not a published crate"
workflow=release.yml
event=push

[[ ! -L "$dest" ]] || die 'unsafe records destination'
mkdir -p "$dest"
for name in "$crate-$version.crate" "$crate.identity.json" "$crate.artifact.json"; do
	[[ ! -e "$dest/$name" && ! -L "$dest/$name" ]] || die "$dest/$name exists; clean explicitly first"
done
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

RECORDPRIMS_EXPECTED_TAG_OBJECT="$anchor_object" \
	RECORDPRIMS_EXPECTED_COMMIT="$anchor_commit" \
	RECORDPRIMS_ANCHOR_OUT="$scratch/anchor" \
	"$root/scripts/release-verify-published-tag.sh" >/dev/null
commit="$(awk -F= '$1=="commit" {print $2}' "$scratch/anchor")"
object="$(awk -F= '$1=="object" {print $2}' "$scratch/anchor")"
[[ "$object" == "$anchor_object" && "$commit" == "$anchor_commit" ]] ||
	die 'verified tag differs from the recorded ceremony anchor'

git cat-file -e "$commit:.github/workflows/$workflow" 2>/dev/null ||
	die "tagged commit has no .github/workflows/$workflow"
workflow_sha256="$(git show "$commit:.github/workflows/$workflow" | "$PYTHON_BIN" -I -B -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')"

runs="$(release_gh run list --repo "$assets_repo" --workflow "$workflow" --branch "$tag" --limit 100 \
	--json databaseId,headSha,conclusion,event \
	--jq "[.[] | select(.headSha == \"$commit\" and .conclusion == \"success\" and .event == \"$event\") | .databaseId]")"
crate_run="${RECORDPRIMS_CRATE_RUN_ID:-}"
release_run="${RECORDPRIMS_RELEASE_RUN_ID:-}"
want_attempt="${RECORDPRIMS_RELEASE_RUN_ATTEMPT:-}"
[[ -z "$crate_run" || -z "$release_run" || "$crate_run" == "$release_run" ]] ||
	die 'RECORDPRIMS_CRATE_RUN_ID and RECORDPRIMS_RELEASE_RUN_ID name different runs'
run="${crate_run:-$release_run}"
[[ -z "$want_attempt" || "$want_attempt" =~ ^[1-9][0-9]*$ ]] ||
	die 'RECORDPRIMS_RELEASE_RUN_ATTEMPT must be a positive integer'
if [[ -n "$run" ]]; then
	[[ "$run" =~ ^[1-9][0-9]*$ ]] || die 'invalid selected run'
	release_gh api "repos/$assets_repo/actions/runs/$run" >"$scratch/run.json" ||
		die "release workflow run $run is unavailable"
	run_branch="$(jq -r '.head_branch // ""' "$scratch/run.json")"
	run_sha="$(jq -r '.head_sha // ""' "$scratch/run.json")"
	[[ "$run_branch" == "$tag" && "$run_sha" == "$commit" ]] ||
		die "run $run belongs to ${run_branch:-an unknown ref} at ${run_sha:-an unknown commit}, not $tag at $commit; unset RECORDPRIMS_RELEASE_RUN_ID (and RECORDPRIMS_CRATE_RUN_ID, RECORDPRIMS_RELEASE_RUN_ATTEMPT) or run make release-find-run"
	jq -e --argjson run "$run" 'index($run) != null' <<<"$runs" >/dev/null ||
		die "selected run is not a successful $workflow run for this tag and commit"
else
	[[ -z "$want_attempt" ]] || die 'RECORDPRIMS_RELEASE_RUN_ATTEMPT needs RECORDPRIMS_RELEASE_RUN_ID'
	[[ "$(jq length <<<"$runs")" == 1 ]] ||
		die 'select an exact successful run with RECORDPRIMS_RELEASE_RUN_ID (make release-find-run)'
	run="$(jq -r '.[0]' <<<"$runs")"
	release_gh api "repos/$assets_repo/actions/runs/$run" >"$scratch/run.json" ||
		die "release workflow run $run is unavailable"
fi
attempt="$(jq -r .run_attempt "$scratch/run.json")"
[[ "$attempt" =~ ^[1-9][0-9]*$ ]] || die 'invalid run attempt'
[[ -z "$want_attempt" || "$attempt" == "$want_attempt" ]] ||
	die "run $run is at attempt $attempt, not RECORDPRIMS_RELEASE_RUN_ATTEMPT=$want_attempt; run make release-find-run"
jq -e --arg commit "$commit" --arg tag "$tag" --arg event "$event" --arg path ".github/workflows/$workflow" \
	'.status == "completed" and .conclusion == "success" and .event == $event and .head_sha == $commit and .head_branch == $tag and .path == $path' \
	"$scratch/run.json" >/dev/null || die 'workflow identity mismatch'

release_gh api "repos/$assets_repo/actions/runs/$run/artifacts?per_page=100" >"$scratch/artifacts.json" ||
	die "could not list artifacts for run $run"
art_name="crate-$crate"
matches="$(jq -c --arg name "$art_name" '[.artifacts // [] | .[] | select(.name == $name and .expired == false)]' "$scratch/artifacts.json")"
[[ "$(jq length <<<"$matches")" == 1 ]] ||
	die "expected exactly one non-expired $art_name artifact on run $run"
jq -e --argjson run "$run" --arg commit "$commit" \
	'.[0] | (.id | type == "number" and . > 0) and (.digest | type == "string" and test("^sha256:[0-9a-f]{64}$")) and .workflow_run.id == $run and .workflow_run.head_sha == $commit' \
	<<<"$matches" >/dev/null || die 'artifact metadata does not match the selected workflow run and commit'
art_id="$(jq -r '.[0].id' <<<"$matches")"
art_digest_raw="$(jq -r '.[0].digest' <<<"$matches")"
art_sha256="${art_digest_raw#sha256:}"

release_gh api "repos/$assets_repo/actions/artifacts/$art_id/zip" >"$scratch/artifact.zip" ||
	die "could not download artifact $art_id"
[[ "$(release_gh api "repos/$assets_repo/actions/runs/$run" --jq .run_attempt)" == "$attempt" ]] ||
	die 'run attempt changed during download'

"$PYTHON_BIN" -I -B "$root/scripts/release-crate-record.py" unpack-artifact \
	"$scratch/artifact.zip" "$scratch/download" "$crate" "$version" \
	--expected-zip-sha256 "$art_sha256"

jq -e --arg run "$run" --arg attempt "$attempt" '.run_id == $run and .run_attempt == $attempt' \
	"$scratch/download/$crate.identity.json" >/dev/null || die 'record names another run or attempt'
"$PYTHON_BIN" -I -B "$root/scripts/release-crate-record.py" check \
	"$scratch/download/$crate.identity.json" "$scratch/download/$crate-$version.crate" \
	--tag "$tag" --object "$object" --commit "$commit" --workflow-sha256 "$workflow_sha256" \
	--crate "$crate" --version "$version" --registry crates-io >"$scratch/digest" || die 'record does not match this release'
crate_sha256="$(tr -d '\r\n' <"$scratch/digest")"
record_sha256="$("$PYTHON_BIN" -I -B -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$scratch/download/$crate.identity.json")"

"$PYTHON_BIN" -I -B - "$scratch/download/$crate.artifact.json" "$tag" "$object" "$commit" "$workflow_sha256" "$crate" "$version" "$run" "$attempt" "$art_id" "$art_name" "$art_sha256" "$record_sha256" "$crate_sha256" <<'PYART'
import json
import sys

out_path, tag, obj, commit, wf_sha, crate, version, run_id, attempt, art_id, art_name, art_sha, rec_sha, crate_sha = sys.argv[1:]
with open(out_path, "w", encoding="utf-8") as handle:
    json.dump(
        {
            "format": "recordprims-crate-artifact/v0",
            "repository": "3leaps/recordprims",
            "tag": tag,
            "object": obj,
            "commit": commit,
            "workflow_sha256": wf_sha,
            "crate": crate,
            "version": version,
            "run_id": run_id,
            "run_attempt": attempt,
            "artifact_id": int(art_id),
            "artifact_name": art_name,
            "artifact_sha256": art_sha,
            "record_sha256": rec_sha,
            "crate_sha256": crate_sha,
        },
        handle,
        indent=2,
        sort_keys=True,
    )
    handle.write("\n")
PYART

cp "$scratch/download/$crate-$version.crate" "$scratch/download/$crate.identity.json" "$scratch/download/$crate.artifact.json" "$dest/"
echo "[ok] fetched $crate $version verification from $workflow run $run attempt $attempt (artifact $art_id): sha256 $crate_sha256"
