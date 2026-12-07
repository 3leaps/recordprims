#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Source this file first in a release-tooling test. It clears every inherited
# RECORDPRIMS_* variable, so a test sets each input it exercises explicitly,
# and keeps only RECORDPRIMS_DECERNOR_BIN (the checker the ceremony controls
# need), and clears GitHub CLI host overrides. It also reports the failing command when a test stops under set -e,
# so a failed assertion is never silent.

release_test_decernor="${RECORDPRIMS_DECERNOR_BIN:-}"
while read -r release_test_name; do
	unset "$release_test_name"
done < <(compgen -v RECORDPRIMS_)
unset release_test_name
if [[ -n "$release_test_decernor" ]]; then
	export RECORDPRIMS_DECERNOR_BIN="$release_test_decernor"
fi
unset release_test_decernor
# GitHub CLI host and repository overrides: release_gh refuses them, and the
# tests answer gh calls with offline stubs.
unset GH_HOST GH_REPO GH_ENTERPRISE_TOKEN GITHUB_ENTERPRISE_TOKEN

# The report goes to the test's own stderr, saved on fd 9 (fixed, for bash
# 3.2), so a step whose stderr is redirected still reports.
exec 9>&2
set -E
release_test_failed() {
	local status="$1" line="$2" command="$3"
	[[ $- == *e* ]] || return 0
	local calls="${BASH_LINENO[*]:1}"
	calls="${calls% 0}"
	[[ "$calls" != 0 ]] || calls=
	echo "error: ${0##*/}: line $line: $command (exit $status)${calls:+; called from lines $calls}" >&9
}
trap 'release_test_failed "$?" "$LINENO" "$BASH_COMMAND"' ERR
