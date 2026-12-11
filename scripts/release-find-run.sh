#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Print the one successful Release (release.yml) push run for the anchored tag
# and commit as RECORDPRIMS_RELEASE_RUN_ID and RECORDPRIMS_RELEASE_RUN_ATTEMPT
# exports, for make release-download and make release-crates-fetch. Read-only;
# any inherited run id or attempt is ignored.
set -euo pipefail
# shellcheck source=scripts/release-assets.sh
source "$(dirname "$0")/release-assets.sh"
# shellcheck source=scripts/release-gh.sh
source "$assets_root/scripts/release-gh.sh"
# shellcheck source=scripts/release-run.sh
source "$assets_root/scripts/release-run.sh"
[[ $# -eq 0 ]] || assets_die 'usage: release-find-run.sh'
release_anchor
release_find_run
release_check_run "$run"
echo "export RECORDPRIMS_RELEASE_RUN_ID=$run"
echo "export RECORDPRIMS_RELEASE_RUN_ATTEMPT=$run_attempt"
echo "# $anchor_tag at $anchor_commit" >&2
