#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Source this file after release-assets.sh and release-gh.sh, and after
# release_anchor. Selects the one successful Release (release.yml) push run
# for the anchored tag and commit.
#
#   RECORDPRIMS_RELEASE_RUN_ID       optional: the run to use. It must be a
#                                    successful Release run for the anchored
#                                    tag and commit; a run for another tag or
#                                    commit is refused.
#   RECORDPRIMS_RELEASE_RUN_ATTEMPT  optional: the run's current attempt must
#                                    equal it.
#
# make release-find-run prints both for the anchored tag.
# shellcheck disable=SC2154 # assets_repo and anchor_* come from release-assets.sh.

# release_find_run: set run to the one successful Release push run at the
# anchored tag and commit, or fail. release_check_run reads its attempt.
release_find_run() {
	local runs count
	runs="$(release_gh run list --repo "$assets_repo" --workflow release.yml --event push --limit 100 \
		--json databaseId,headSha,headBranch,status,conclusion,workflowName)" ||
		assets_die 'could not list release workflow runs'
	runs="$(jq -c --arg sha "$anchor_commit" --arg tag "$anchor_tag" '
		[.[] | select(.headSha == $sha and .headBranch == $tag and .status == "completed"
			and .conclusion == "success" and .workflowName == "Release")]' <<<"$runs")" ||
		assets_die 'could not read the release workflow runs'
	count="$(jq length <<<"$runs")"
	[[ "$count" == 1 ]] ||
		assets_die "need exactly one successful release.yml run for $anchor_tag at $anchor_commit, found $count (set RECORDPRIMS_RELEASE_RUN_ID)"
	run="$(jq -r '.[0].databaseId' <<<"$runs")"
}

# release_check_run RUN [ATTEMPT]: RUN must be a successful Release run for
# the anchored tag and commit, at ATTEMPT when given. Sets run_attempt to the
# run's current attempt.
release_check_run() {
	local id="$1" want="${2:-}" view branch sha
	[[ "$id" =~ ^[1-9][0-9]*$ ]] || assets_die 'RECORDPRIMS_RELEASE_RUN_ID must be numeric'
	[[ -z "$want" || "$want" =~ ^[1-9][0-9]*$ ]] || assets_die 'RECORDPRIMS_RELEASE_RUN_ATTEMPT must be a positive integer'
	view="$(release_gh run view "$id" --repo "$assets_repo" \
		--json attempt,headSha,headBranch,status,conclusion,workflowName)" ||
		assets_die "release workflow run $id is unavailable"
	branch="$(jq -r '.headBranch // ""' <<<"$view")"
	sha="$(jq -r '.headSha // ""' <<<"$view")"
	if [[ "$branch" != "$anchor_tag" || "$sha" != "$anchor_commit" ]]; then
		assets_die "run $id belongs to ${branch:-an unknown ref} at ${sha:-an unknown commit}, not $anchor_tag at $anchor_commit; unset RECORDPRIMS_RELEASE_RUN_ID (and RECORDPRIMS_RELEASE_RUN_ATTEMPT) or run make release-find-run"
	fi
	jq -e '.conclusion == "success" and .workflowName == "Release"' <<<"$view" >/dev/null ||
		assets_die "run $id is not a successful release run for the anchored commit"
	run_attempt="$(jq -r 'if (.attempt | type) == "number" and .attempt >= 1 and (.attempt | floor) == .attempt
		then .attempt else "invalid" end' <<<"$view")"
	[[ "$run_attempt" =~ ^[1-9][0-9]*$ ]] || assets_die "run $id reports no valid attempt"
	[[ -z "$want" || "$run_attempt" == "$want" ]] ||
		assets_die "run $id is at attempt $run_attempt, not RECORDPRIMS_RELEASE_RUN_ATTEMPT=$want; run make release-find-run"
}

# release_select_run: the pinned run (RECORDPRIMS_RELEASE_RUN_ID), else the one
# found; either way checked, at RECORDPRIMS_RELEASE_RUN_ATTEMPT when set.
# Sets run and run_attempt.
release_select_run() {
	run="${RECORDPRIMS_RELEASE_RUN_ID:-}"
	if [[ -z "$run" ]]; then
		[[ -z "${RECORDPRIMS_RELEASE_RUN_ATTEMPT:-}" ]] ||
			assets_die 'RECORDPRIMS_RELEASE_RUN_ATTEMPT needs RECORDPRIMS_RELEASE_RUN_ID'
		release_find_run
	fi
	release_check_run "$run" "${RECORDPRIMS_RELEASE_RUN_ATTEMPT:-}"
}
