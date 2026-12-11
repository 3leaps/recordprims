#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Mock remote/API state for the crate verification handoff: the exact run of
# release.yml at the anchored commit, its current attempt, the workflow digest,
# the numeric GitHub Actions artifact id and zip digest, the record's identity,
# and the archive digest each bind the fetch.
# shellcheck disable=SC2016
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"
# shellcheck source=scripts/release-test-env.sh
source "$root/scripts/release-test-env.sh"
PYTHON_BIN="${PYTHON:-python3}"
export PYTHON="$PYTHON_BIN" PYTHONDONTWRITEBYTECODE=1
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
fixture="$scratch/repo"
git init -q "$fixture"
mkdir -p "$fixture/scripts" "$fixture/config/release" "$fixture/.github/workflows" "$scratch/bin"
cp "$root/scripts/"{release-assets.sh,release-gh.sh,release-crates-fetch.sh,release-crate-record.py} "$fixture/scripts/"
printf 'recordprims\n' >"$fixture/config/release/publishable-crates.txt"
printf '1.2.3\n' >"$fixture/VERSION"
printf 'name: Release\non:\n  push:\n    tags:\n      - "v*"\npermissions:\n  contents: read\njobs: {}\n' >"$fixture/.github/workflows/release.yml"
wf_sha="$("$PYTHON_BIN" -I -B -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$fixture/.github/workflows/release.yml")"
cat >"$fixture/scripts/release-verify-published-tag.sh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
object=1111111111111111111111111111111111111111
[[ "${MOVED:-0}" == 0 ]] || object=6666666666666666666666666666666666666666
[[ "$RECORDPRIMS_EXPECTED_TAG_OBJECT" == "$object" && "$RECORDPRIMS_EXPECTED_COMMIT" == "$FIXTURE_COMMIT" ]] ||
	{ echo 'error: published tags differ from the anchor' >&2; exit 1; }
printf 'tag=v1.2.3\nobject=%s\ncommit=%s\n' "$object" "$FIXTURE_COMMIT" >"$RECORDPRIMS_ANCHOR_OUT"
SH
chmod +x "$fixture/scripts/"*.sh
git -C "$fixture" config user.name fixture
git -C "$fixture" config user.email fixture@example.invalid
git -C "$fixture" config commit.gpgsign false
git -C "$fixture" add -A
git -C "$fixture" commit -qm fixture
commit="$(git -C "$fixture" rev-parse HEAD)"
object=1111111111111111111111111111111111111111
printf 'tag=v1.2.3\nobject=%s\ncommit=%s\n' "$object" "$commit" >"$scratch/ceremony.anchor"

cat >"$scratch/build-artifact-zip.py" <<'PYZIP'
import hashlib
import json
import os
import stat
import sys
import zipfile

zip_out = sys.argv[1]
crate = os.environ.get("CRATE", "recordprims")
crate_bytes = f"package bytes of {crate}".encode("utf-8")
digest = hashlib.sha256(crate_bytes).hexdigest()
if os.environ.get("TAMPER", "0") != "0":
    crate_bytes += b"x"
record = {
    "format": "recordprims-crate-verification/v0",
    "repository": "3leaps/recordprims",
    "tag": "v1.2.3",
    "object": os.environ.get("RECORD_OBJECT", "1" * 40),
    "commit": os.environ["FIXTURE_COMMIT"],
    "workflow_sha256": os.environ.get("RECORD_WF_SHA", os.environ["FIXTURE_WF_SHA"]),
    "crate": crate,
    "version": "1.2.3",
    "cargo": "cargo 1.88.0",
    "registry": os.environ.get("RECORD_REGISTRY", "crates-io"),
    "sha256": digest,
    "run_id": os.environ.get("RECORD_RUN", "7"),
    "run_attempt": os.environ.get("RECORD_ATTEMPT", "2"),
}
if os.environ.get("RECORD_EXTRA_KEY"):
    record["extra"] = os.environ["RECORD_EXTRA_KEY"]

with zipfile.ZipFile(zip_out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    if os.environ.get("LINK", "0") != "0":
        zi = zipfile.ZipInfo(f"{crate}-1.2.3.crate")
        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(zi, b"VERSION")
    else:
        zf.writestr(f"{crate}-1.2.3.crate", crate_bytes)
    zf.writestr(f"{crate}.identity.json", json.dumps(record, indent=2, sort_keys=True) + "\n")
    if os.environ.get("EXTRA", "0") != "0":
        zf.writestr(".extra", b"extra")

print(hashlib.sha256(open(zip_out, "rb").read()).hexdigest())
PYZIP

cat >"$scratch/bin/gh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"$FIXTURE_CALLS"
case "$1 $2" in
'run list')
	[[ "$*" == *"--workflow ${RUN_WORKFLOW:-release.yml} "* && "$*" == *"\"${RUN_EVENT:-push}\""* ]] || { echo '[]'; exit 0; }
	[[ "${MULTIPLE:-0}" == 0 ]] && echo '[7]' || echo '[7,8]' ;;
'api repos/3leaps/recordprims/actions/runs/7')
	if [[ "$*" == *'--jq'* ]]; then
		[[ "${ATTEMPT_MOVED:-0}" == 0 ]] && echo 2 || echo 3
	else
		printf '{"run_attempt":2,"status":"completed","conclusion":"success","event":"%s","head_sha":"%s","head_branch":"%s","path":".github/workflows/%s"}\n' \
			"${RUN_EVENT:-push}" "${RUN_SHA:-$FIXTURE_COMMIT}" "${RUN_BRANCH:-v1.2.3}" "${RUN_PATH:-${RUN_WORKFLOW:-release.yml}}"
	fi ;;
'api repos/3leaps/recordprims/actions/runs/9')
	printf '{"run_attempt":1,"status":"completed","conclusion":"failure","event":"push","head_sha":"%s","head_branch":"v1.2.3","path":".github/workflows/release.yml"}\n' "$FIXTURE_COMMIT" ;;
'api repos/3leaps/recordprims/actions/runs/47')
	printf '{"run_attempt":1,"status":"completed","conclusion":"success","event":"push","head_sha":"%s","head_branch":"v1.2.2","path":".github/workflows/release.yml"}\n' 2222222222222222222222222222222222222222 ;;
'api repos/3leaps/recordprims/actions/runs/7/artifacts?per_page=100')
	if [[ "${NO_ARTIFACTS:-0}" != 0 ]]; then
		printf '{"total_count":0,"artifacts":[]}\n'
		exit 0
	fi
	zsha="$("${PYTHON:-python3}" -I -B "$FIXTURE_ZIP_BUILDER" "$FIXTURE_ZIP_FILE")"
	if [[ "${BAD_ART_DIGEST:-0}" != 0 ]]; then
		zsha="0000000000000000000000000000000000000000000000000000000000000000"
	fi
	expired="false"
	[[ "${ART_EXPIRED:-0}" == 0 ]] || expired="true"
	art_run="${ART_RUN_ID:-7}"
	art_sha="${ART_HEAD_SHA:-$FIXTURE_COMMIT}"
	if [[ "${DUP_ARTIFACTS:-0}" != 0 ]]; then
		printf '{"total_count":2,"artifacts":[{"id":9001,"name":"crate-%s","expired":false,"digest":"sha256:%s","workflow_run":{"id":%s,"head_sha":"%s"}},{"id":9002,"name":"crate-%s","expired":false,"digest":"sha256:%s","workflow_run":{"id":%s,"head_sha":"%s"}}]}\n' \
			"${CRATE:-recordprims}" "$zsha" "$art_run" "$art_sha" "${CRATE:-recordprims}" "$zsha" "$art_run" "$art_sha"
	else
		printf '{"total_count":1,"artifacts":[{"id":9001,"name":"crate-%s","expired":%s,"digest":"sha256:%s","workflow_run":{"id":%s,"head_sha":"%s"}}]}\n' \
			"${CRATE:-recordprims}" "$expired" "$zsha" "$art_run" "$art_sha"
	fi ;;
'api repos/3leaps/recordprims/actions/artifacts/9001/zip')
	cat "$FIXTURE_ZIP_FILE" ;;
*) exit 1 ;;
esac
SH
chmod +x "$scratch/bin/gh"
export PATH="$scratch/bin:$PATH" FIXTURE_CALLS="$scratch/calls" FIXTURE_COMMIT="$commit" FIXTURE_REPO="$fixture"
export FIXTURE_WF_SHA="$wf_sha" FIXTURE_ZIP_BUILDER="$scratch/build-artifact-zip.py" FIXTURE_ZIP_FILE="$scratch/current.zip"
export RECORDPRIMS_RELEASE_ANCHOR_FILE="$scratch/ceremony.anchor" RECORDPRIMS_RELEASE_TAG=v1.2.3
cd "$fixture"
fetch() {
	rm -rf "$scratch/records"
	./scripts/release-crates-fetch.sh v1.2.3 "$@" "$scratch/records"
}
refused() {
	local reason="$1"
	shift
	if env "$@" bash -c 'rm -rf "$1/records"; ./scripts/release-crates-fetch.sh v1.2.3 "${CRATE:-recordprims}" "$1/records"' _ "$scratch" >"$scratch/output" 2>&1; then
		echo "error: fetch accepted: $*" >&2
		exit 1
	fi
	grep -q -- "$reason" "$scratch/output" || {
		echo "error: refused for another reason than '$reason': $*" >&2
		cat "$scratch/output" >&2
		exit 1
	}
}

fetch recordprims >/dev/null
[[ -f "$scratch/records/recordprims-1.2.3.crate" && -f "$scratch/records/recordprims.identity.json" && -f "$scratch/records/recordprims.artifact.json" ]]
"$PYTHON_BIN" -I -B "$fixture/scripts/release-crate-record.py" check-artifact \
	"$scratch/records/recordprims.artifact.json" \
	"$scratch/records/recordprims.identity.json" \
	"$scratch/records/recordprims-1.2.3.crate" \
	--tag v1.2.3 --object "$object" --commit "$commit" --workflow-sha256 "$wf_sha" \
	--crate recordprims --version 1.2.3 >/dev/null

refused 'is not a published crate' CRATE=recordprims-cli
refused 'is not a published crate' CRATE=--bad-flag
refused 'select an exact successful run' MULTIPLE=1
refused 'is not a successful release.yml run' MULTIPLE=1 RECORDPRIMS_CRATE_RUN_ID=9
refused 'is not a successful release.yml run' MULTIPLE=1 RECORDPRIMS_RELEASE_RUN_ID=9
# A pinned run from another release names its tag and the way out.
refused 'run 47 belongs to v1.2.2 at 2222222222222222222222222222222222222222' RECORDPRIMS_RELEASE_RUN_ID=47
grep -q 'unset RECORDPRIMS_RELEASE_RUN_ID' "$scratch/output"
grep -q 'make release-find-run' "$scratch/output"
refused 'run 47 belongs to v1.2.2' RECORDPRIMS_CRATE_RUN_ID=47
refused 'name different runs' RECORDPRIMS_CRATE_RUN_ID=7 RECORDPRIMS_RELEASE_RUN_ID=47
# The attempt, when given, must be the run's current attempt.
refused 'is at attempt 2, not RECORDPRIMS_RELEASE_RUN_ATTEMPT=1' RECORDPRIMS_RELEASE_RUN_ID=7 RECORDPRIMS_RELEASE_RUN_ATTEMPT=1
refused 'is at attempt 2, not RECORDPRIMS_RELEASE_RUN_ATTEMPT=1' RECORDPRIMS_CRATE_RUN_ID=7 RECORDPRIMS_RELEASE_RUN_ATTEMPT=1
refused 'needs RECORDPRIMS_RELEASE_RUN_ID' RECORDPRIMS_RELEASE_RUN_ATTEMPT=2
refused 'must be a positive integer' RECORDPRIMS_RELEASE_RUN_ID=7 RECORDPRIMS_RELEASE_RUN_ATTEMPT=x
rm -rf "$scratch/records"
env MULTIPLE=1 RECORDPRIMS_RELEASE_RUN_ID=7 RECORDPRIMS_RELEASE_RUN_ATTEMPT=2 \
	./scripts/release-crates-fetch.sh v1.2.3 recordprims "$scratch/records" >/dev/null
rm -rf "$scratch/records"
env RECORDPRIMS_CRATE_RUN_ID=7 RECORDPRIMS_RELEASE_RUN_ID=7 \
	./scripts/release-crates-fetch.sh v1.2.3 recordprims "$scratch/records" >/dev/null
refused 'workflow identity mismatch' RUN_SHA=0000000000000000000000000000000000000000
refused 'workflow identity mismatch' RUN_BRANCH=main
refused 'workflow identity mismatch' RUN_PATH=ci.yml
refused 'expected exactly one non-expired' NO_ARTIFACTS=1
refused 'expected exactly one non-expired' ART_EXPIRED=1
refused 'expected exactly one non-expired' DUP_ARTIFACTS=1
refused 'artifact metadata does not match' ART_RUN_ID=8
refused 'artifact metadata does not match' ART_HEAD_SHA=0000000000000000000000000000000000000000
refused 'downloaded CI artifact zip digest does not match' BAD_ART_DIGEST=1
refused 'run attempt changed during download' ATTEMPT_MOVED=1
refused 'record names another run or attempt' RECORD_RUN=8
refused 'record names another run or attempt' RECORD_ATTEMPT=1
refused 'record does not match this release' RECORD_OBJECT=4444444444444444444444444444444444444444
refused 'record does not match this release' RECORD_WF_SHA=7777777777777777777777777777777777777777777777777777777777777777
refused 'record does not match this release' RECORD_EXTRA_KEY=x
refused 'record does not match this release' RECORD_REGISTRY=testreg
refused 'record does not match this release' TAMPER=1
refused 'other entries than the package' EXTRA=1
refused 'unsafe artifact entry' LINK=1
refused 'ceremony anchor' -u RECORDPRIMS_RELEASE_ANCHOR_FILE
sed 's/^object=.*/object=5555555555555555555555555555555555555555/' "$scratch/ceremony.anchor" >"$scratch/other.anchor"
refused 'published tags differ from the anchor' RECORDPRIMS_RELEASE_ANCHOR_FILE="$scratch/other.anchor"
printf 'module_object=%s\n' 3333333333333333333333333333333333333333 | cat "$scratch/ceremony.anchor" - >"$scratch/other.anchor"
refused 'the ceremony anchor is malformed' RECORDPRIMS_RELEASE_ANCHOR_FILE="$scratch/other.anchor"
refused 'published tags differ from the anchor' MOVED=1

fetch recordprims >/dev/null
if ./scripts/release-crates-fetch.sh v1.2.3 recordprims "$scratch/records" >"$scratch/output" 2>&1; then
	echo 'error: fetch overwrote an existing record' >&2
	exit 1
fi
grep -q 'clean explicitly first' "$scratch/output"
echo '[ok] crate verification handoff binds run, attempt, workflow digest, artifact id/zip digest, record identity and archive digest'
