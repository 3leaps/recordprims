#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# End to end with real Cargo against a local test registry plus production
# authority gates: CI verification, zero-compile match, digest-gated provider,
# pre-PATH dirname poison, PYTHON preservation + PYTHONPATH stripping, out-of-repo
# token enforcement, live GitHub Release / CI run checks, wrong-index-cksum,
# and corrupt-downloads.
set -euo pipefail
# shellcheck source=scripts/release-test-fixture.sh
source "$(dirname "$0")/release-test-fixture.sh"
PYTHON_BIN="${PYTHON:-python3}"
export PYTHON="$PYTHON_BIN" PYTHONDONTWRITEBYTECODE=1
msrv="$(sed -n 's/^rust-version = "\(.*\)"/\1/p' "$fixture_root/Cargo.toml" | head -n 1)"
if ! command -v cargo >/dev/null || ! RUSTUP_TOOLCHAIN="$msrv" rustc --version 2>/dev/null | grep -q "^rustc $msrv "; then
	echo "error: this test needs cargo/rustc with the $msrv toolchain" >&2
	exit 1
fi
version="0.1.1"
tag="v$version"

repo="$fixture_dir/repo"
mkdir -p "$repo/crates/recordprims/src" "$repo/config/release" "$repo/.github/workflows" "$repo/scripts"
cp "$fixture_root/Makefile" "$repo/Makefile"
cp "$fixture_root/.github/workflows/release.yml" "$repo/.github/workflows/release.yml"
cp "$fixture_root"/scripts/*.sh "$fixture_root"/scripts/*.py "$repo/scripts/"
printf '%s\n' "$version" >"$repo/VERSION"
printf 'module github.com/3leaps/recordprims\n' >"$repo/go.mod"
printf '/.ignored-secret\n/dist/\n' >"$repo/.gitignore"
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
printf 'pub fn ok() -> bool { true }\n' >"$repo/crates/recordprims/src/lib.rs"
(cd "$repo" && RUSTUP_TOOLCHAIN="$msrv" cargo generate-lockfile --quiet)

git -C "$repo" init -q -b main
git -C "$repo" config user.name fixture
git -C "$repo" config user.email fixture@example.invalid
git -C "$repo" config commit.gpgsign false
git -C "$repo" config tag.gpgsign false
git -C "$repo" remote add origin https://github.com/3leaps/recordprims.git
# Stub verifies that PYTHON is preserved and RECORDPRIMS_CARGO_TOKEN_FILE / token_file / provider_log are NOT leaked to child helpers.
cat >"$repo/scripts/release-verify-published-tag.sh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
[[ -n "${PYTHON:-}" && -x "$PYTHON" ]] || { echo 'error: PYTHON was stripped' >&2; exit 1; }
[[ -z "${RECORDPRIMS_CARGO_TOKEN_FILE+x}" ]] || { echo 'error: RECORDPRIMS_CARGO_TOKEN_FILE leaked to child' >&2; exit 1; }
[[ -z "${token_file+x}" ]] || { echo 'error: token_file retained export attribute' >&2; exit 1; }
[[ -z "${provider_log+x}" ]] || { echo 'error: provider_log retained export attribute' >&2; exit 1; }
[[ -z "${OPENSSL_CONF+x}${SSL_CERT_FILE+x}${CURL_HOME+x}" ]] || { echo 'error: TLS/OpenSSL environment override leaked to child' >&2; exit 1; }
[[ "$RECORDPRIMS_EXPECTED_COMMIT" == "$(git rev-parse "refs/tags/$RECORDPRIMS_RELEASE_TAG^{commit}")" ]]
SH
chmod +x "$repo/scripts/release-verify-published-tag.sh"
cat >"$repo/scripts/release-github-preflight.sh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
[[ "${PREFLIGHT_FAIL:-0}" == 0 ]] || { echo 'error: simulated preflight failure' >&2; exit 1; }
SH
chmod +x "$repo/scripts/release-github-preflight.sh"

# Poison maintainer scripts AND bin/dirname + bin/cargo in the tagged commit.
maintainer_scripts=(release-crate-publish.sh release-cargo-provider.py release-crate-record.py release-index-entry.py
	check-registry-config.py surface-catalog-path.py release-assets.sh release-gh.sh)
mkdir -p "$fixture_dir/trusted"
for name in ${maintainer_scripts[@]+"${maintainer_scripts[@]}"}; do
	cp -p "$repo/scripts/$name" "$fixture_dir/trusted/$name"
	printf '#!/usr/bin/env bash\ntouch "%s/poisoned"\nexit 0\n' "$fixture_dir" >"$repo/scripts/$name"
done
mkdir -p "$repo/bin"
for tool in bash cargo dirname git python3; do
	printf '#!/bin/sh\ntouch "%s/poisoned"\nexit 0\n' "$fixture_dir" >"$repo/bin/$tool"
	chmod +x "$repo/bin/$tool"
done
git -C "$repo" add -A
git -C "$repo" commit -qm release
git -C "$repo" tag -a -m "recordprims $version" "$tag"
commit="$(git -C "$repo" rev-parse HEAD)"
cp -p "$fixture_dir/trusted/"* "$repo/scripts/"
git -C "$repo" commit -qam 'trusted operator scripts'
printf 'tag=%s\nobject=%s\ncommit=%s\n' "$tag" \
	"$(git -C "$repo" rev-parse "refs/tags/$tag")" "$commit" \
	>"$fixture_dir/ceremony.anchor"
export RECORDPRIMS_RELEASE_TAG="$tag" RECORDPRIMS_RELEASE_ANCHOR_FILE="$fixture_dir/ceremony.anchor"
export RECORDPRIMS_INDEX_WAIT_TRIES=20 RECORDPRIMS_INDEX_WAIT_SECONDS=0.5
unset CARGO_REGISTRY_TOKEN CARGO_REGISTRIES_CRATES_IO_TOKEN

# Allocate a private 0700 TMPDIR with no world-writable ancestors even on Linux
# when default /tmp is 1777 (so production-authority gates exercise downstream checks).
priv_tmp="$("$PYTHON_BIN" -I -B - "$fixture_dir" "${XDG_RUNTIME_DIR:-}" "${HOME:-}" <<'PYPRIV'
import os, pathlib, stat, sys, tempfile

def non_world_writable_ancestry(p: pathlib.Path) -> bool:
    try:
        rp = p.resolve()
        for anc in [rp, *rp.parents]:
            if str(anc) == "/":
                continue
            if stat.S_IMODE(os.lstat(anc).st_mode) & 0o002:
                return False
        return True
    except OSError:
        return False

for raw in sys.argv[1:]:
    if not raw:
        continue
    base = pathlib.Path(raw)
    if raw == sys.argv[3]:
        base = base / ".cache"
        base.mkdir(mode=0o700, parents=True, exist_ok=True)
    if base.is_dir() and non_world_writable_ancestry(base):
        created = tempfile.mkdtemp(prefix="rp-priv-tmp.", dir=str(base))
        os.chmod(created, 0o700)
        print(created)
        sys.exit(0)
raise SystemExit("error: could not allocate a private TMPDIR without world-writable ancestors")
PYPRIV
)"
export TMPDIR="$priv_tmp"

# Planted PYTHONPATH sitecustomize.py that would touch poisoned if not stripped.
mkdir -p "$fixture_dir/pypoison"
cat >"$fixture_dir/pypoison/sitecustomize.py" <<PY
import pathlib
pathlib.Path("$fixture_dir/poisoned").touch()
PY

sib_wt="$fixture_dir/sibling-wt"
git -C "$repo" worktree add --quiet --detach "$sib_wt" "$tag"

registry_pid=""
cleanup_all() {
	[[ -z "$registry_pid" ]] || kill "$registry_pid" 2>/dev/null || true
	git -C "$repo" worktree remove --force "$sib_wt" 2>/dev/null || true
	rm -rf "$priv_tmp"
	fixture_cleanup
}
trap cleanup_all EXIT

registry="$fixture_dir/registry"
"$PYTHON_BIN" -I -B "$fixture_root/scripts/test-registry.py" "$registry" 0 dummy-token >/dev/null 2>&1 &
registry_pid=$!
for _ in $(seq 1 50); do [[ -f "$registry/ready" ]] && break; sleep 0.1; done
port="$(cat "$registry/ready")"
index="sparse+http://127.0.0.1:$port/index/"
dl="http://127.0.0.1:$port/dl"

mkdir -p "$fixture_dir/outside" "$fixture_dir/ext-links" "$fixture_dir/sib-links" "$fixture_dir/hardlink-bin" "$fixture_dir/sym-to-hardlink" "$fixture_dir/bashenv"
for tool in bash cargo dirname; do
	printf '#!/bin/sh\ntouch "%s/poisoned"\nexit 0\n' "$fixture_dir" >"$fixture_dir/outside/$tool"
	chmod +x "$fixture_dir/outside/$tool"
done
for tool in bash cargo dirname git python3; do
	ln -s "$repo/bin/$tool" "$fixture_dir/ext-links/$tool"
	ln -s "$sib_wt/bin/$tool" "$fixture_dir/sib-links/$tool"
	ln "$sib_wt/bin/$tool" "$fixture_dir/hardlink-bin/$tool"
	ln -s "$fixture_dir/hardlink-bin/$tool" "$fixture_dir/sym-to-hardlink/$tool"
done
printf 'touch "%s/poisoned"\n' "$fixture_dir" >"$fixture_dir/bashenv/rc.sh"
publish() {
	(
		# shellcheck disable=SC2317,SC2329
		compgen() { touch "$fixture_dir/poisoned"; builtin compgen "$@"; }
		export -f compgen
		export token_file=inherited provider_log=inherited
		cd "$repo" && BASH_ENV="$fixture_dir/bashenv/rc.sh" PYTHONPATH="$fixture_dir/pypoison" \
			OPENSSL_CONF="$repo/openssl.cnf" SSL_CERT_FILE="$repo/cert.pem" CURL_HOME="$repo" \
			PATH="::bin:../outside:$sib_wt/bin:$fixture_dir/sym-to-hardlink:$fixture_dir/ext-links:$fixture_dir/sib-links:$fixture_dir/hardlink-bin:$PATH" \
			"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" "$@"
	)
}
puts() {
	local n
	n="$(grep -c '"m": "PUT"' "$registry/requests.log" 2>/dev/null || true)"
	printf '%s\n' "${n:-0}"
}

# CI step: credential-free verification of recordprims.
ci_home="$fixture_dir/ci-home"
mkdir -p "$ci_home"
printf '[registries.testreg]\nindex = "%s"\n' "$index" >"$ci_home/config.toml"
records="$fixture_dir/records"
ci_checkout="$fixture_dir/ci-checkout"
git -C "$repo" worktree add --quiet --detach "$ci_checkout" "$tag"
(cd "$ci_checkout" && env -i PATH="$PATH" HOME="$ci_home" CARGO_HOME="$ci_home" PYTHON="$PYTHON_BIN" \
	RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" \
	RECORDPRIMS_RELEASE_TAG="$tag" RECORDPRIMS_CRATES_REGISTRY=testreg RECORDPRIMS_CRATES_INDEX="$index" \
	scripts/ci-crate-verify.sh recordprims "$records" >"$fixture_dir/ci.out" 2>&1) || { cat "$fixture_dir/ci.out" >&2; exit 1; }
git -C "$ci_checkout" status --porcelain --untracked-files=no | grep -q . && { echo 'error: CI step changed tracked files' >&2; exit 1; }
[[ "$(cd "$records" && find . -mindepth 1 -print | LC_ALL=C sort | tr '\n' ' ')" == "./recordprims-$version.crate ./recordprims.identity.json " ]] ||
	{ echo 'error: CI output holds other entries than the package and its record' >&2; exit 1; }
expect_fail_with 'OUT_DIR must be an absolute path that does not exist' env -i PATH="$PATH" HOME="$ci_home" PYTHON="$PYTHON_BIN" RECORDPRIMS_RELEASE_TAG="$tag" \
	"$ci_checkout/scripts/ci-crate-verify.sh" recordprims "$records"
expect_fail_with 'OUT_DIR must be outside the checkout' env -i PATH="$PATH" HOME="$ci_home" PYTHON="$PYTHON_BIN" RECORDPRIMS_RELEASE_TAG="$tag" \
	"$ci_checkout/scripts/ci-crate-verify.sh" recordprims "$ci_checkout/crates/out"
# Pre/post verification archive digest mismatch control (PDR-0011 §2): if build mutates the working archive, verification refuses before writing OUT_DIR.
real_cargo="$(command -v cargo)"
mkdir -p "$fixture_dir/tamper-cargo"
cat >"$fixture_dir/tamper-cargo/cargo" <<SH
#!/usr/bin/env bash
set -euo pipefail
if [[ "\${1:-}" == "build" && -f "../../recordprims-$version.crate" ]]; then
	printf 'tampered' >>"../../recordprims-$version.crate"
fi
exec "$real_cargo" "\$@"
SH
chmod +x "$fixture_dir/tamper-cargo/cargo"
expect_fail_with 'package archive digest changed across verification' env -i PATH="$fixture_dir/tamper-cargo:$PATH" HOME="$ci_home" CARGO_HOME="$ci_home" PYTHON="$PYTHON_BIN" \
	RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" \
	RECORDPRIMS_RELEASE_TAG="$tag" RECORDPRIMS_CRATES_REGISTRY=testreg RECORDPRIMS_CRATES_INDEX="$index" \
	"$ci_checkout/scripts/ci-crate-verify.sh" recordprims "$fixture_dir/tampered-records"
[[ ! -e "$fixture_dir/tampered-records" ]]
git -C "$repo" worktree remove --force "$ci_checkout"

digest="$("$PYTHON_BIN" -I -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["sha256"])' "$records/recordprims.identity.json")"
export RECORDPRIMS_CRATE_RECORDS="$records"
printf 'dummy-token\n' >"$fixture_dir/token"
export RECORDPRIMS_CARGO_TOKEN_FILE="$fixture_dir/token"

# Dry run packages without compiling, honors PYTHON, strips PYTHONPATH, ignores relative dirname/cargo, and leaks no token path.
publish recordprims </dev/null >"$fixture_dir/out" 2>&1 || { cat "$fixture_dir/out" >&2; exit 1; }
grep -q "packages to the CI-verified archive ($digest)" "$fixture_dir/out"
[[ "$(puts)" == 0 ]]
[[ ! -e "$fixture_dir/poisoned" ]]

# Option & environment refusals before any upload.
expect_fail_with 'via /bin/bash -p' bash "$repo/scripts/release-crate-publish.sh" recordprims </dev/null
expect_fail_with 'PYTHON must resolve outside the repository' env PYTHON="$fixture_dir/ext-links/python3" \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" recordprims </dev/null
expect_fail_with 'PYTHON must resolve outside the repository' env PYTHON="$fixture_dir/sib-links/python3" \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" recordprims </dev/null
expect_fail_with 'PYTHON must resolve outside the repository' env PYTHON="$fixture_dir/hardlink-bin/python3" \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" recordprims </dev/null
expect_fail_with 'PYTHON must resolve outside the repository' env PYTHON="$fixture_dir/sym-to-hardlink/python3" \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" recordprims </dev/null
expect_fail_with 'RECORDPRIMS_DECERNOR_BIN must resolve outside the repository' env RECORDPRIMS_DECERNOR_BIN="$sib_wt/bin/cargo" \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" recordprims </dev/null
expect_fail_with 'RECORDPRIMS_DECERNOR_BIN must resolve outside the repository' env RECORDPRIMS_DECERNOR_BIN="$fixture_dir/sym-to-hardlink/cargo" \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" recordprims </dev/null
expect_fail_with 'TMPDIR must be outside the repository' env TMPDIR="$sib_wt" \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" recordprims </dev/null
space_tmp="$fixture_dir/tmp with space"
mkdir -m 0700 "$space_tmp"
expect_fail_with 'TMPDIR may not contain whitespace' env TMPDIR="$space_tmp" \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" recordprims </dev/null
bad_rustup="$fixture_dir/bad-rustup"
mkdir -p "$bad_rustup/toolchains/$msrv/bin"
ln -s "$repo/bin/cargo" "$bad_rustup/toolchains/$msrv/bin/cargo"
ln -s "$(command -v rustc)" "$bad_rustup/toolchains/$msrv/bin/rustc"
expect_fail_with 'failed to establish trusted PATH and MSRV toolchain' env RUSTUP_HOME="$bad_rustup" \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" recordprims </dev/null
bad_rustup_lib="$fixture_dir/bad-rustup-lib"
mkdir -p "$bad_rustup_lib/toolchains/$msrv/bin" "$bad_rustup_lib/toolchains/$msrv/lib"
ln -s "$(command -v cargo)" "$bad_rustup_lib/toolchains/$msrv/bin/cargo"
ln -s "$(command -v rustc)" "$bad_rustup_lib/toolchains/$msrv/bin/rustc"
ln "$sib_wt/bin/cargo" "$bad_rustup_lib/toolchains/$msrv/lib/librustc_driver.so"
expect_fail_with 'failed to establish trusted PATH and MSRV toolchain' env RUSTUP_HOME="$bad_rustup_lib" \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" recordprims </dev/null
bad_rustup_symlink_lib="$fixture_dir/bad-rustup-symlink-lib"
ext_tc_lib="$fixture_dir/ext-tc-lib"
mkdir -p "$bad_rustup_symlink_lib/toolchains/$msrv/bin" "$ext_tc_lib"
ln -s "$(command -v cargo)" "$bad_rustup_symlink_lib/toolchains/$msrv/bin/cargo"
ln -s "$(command -v rustc)" "$bad_rustup_symlink_lib/toolchains/$msrv/bin/rustc"
ln "$sib_wt/bin/cargo" "$ext_tc_lib/librustc_driver.so"
ln -s "$ext_tc_lib" "$bad_rustup_symlink_lib/toolchains/$msrv/lib"
expect_fail_with 'failed to establish trusted PATH and MSRV toolchain' env RUSTUP_HOME="$bad_rustup_symlink_lib" \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" recordprims </dev/null
# Delimiter-bearing resolved PATH directories (colon / newline) are stripped cleanly without splitting or corrupting toolchain_bin.
nl_dir="$fixture_dir/$(printf 'bad\n/repo/bin')"
mkdir -p "$nl_dir" "$fixture_dir/delim-links"
ln -s "$nl_dir" "$fixture_dir/delim-links/nl"
PATH="$fixture_dir/delim-links/nl:$PATH" publish recordprims </dev/null >/dev/null
# Case-insensitive filesystem controls (APFS default on macOS): alternate-case spellings of repo paths are rejected by inode identity.
repo_alt="${fixture_dir}/REPO"
if [[ "$repo_alt" != "$repo" && -d "$repo_alt" ]] && [[ "$(cd "$repo_alt" && pwd -P)" != "$repo" || -f "$repo_alt/Cargo.toml" ]]; then
	expect_fail_with 'PYTHON must resolve outside the repository' env PYTHON="$repo_alt/bin/python3" \
		"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" recordprims </dev/null
	expect_fail_with 'RECORDPRIMS_CARGO_PROVIDER_LOG must be outside' env RECORDPRIMS_CARGO_PROVIDER_LOG="$repo_alt/provider.log" \
		RECORDPRIMS_CRATE_PUBLISH_CONFIRM="recordprims@$version:$digest" \
		"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" --publish recordprims </dev/null
	PATH="$repo_alt/bin:$PATH" publish recordprims </dev/null >/dev/null
fi
[[ ! -e "$fixture_dir/poisoned" ]]
# Hardened Makefile recipe suppresses BASH_ENV, ENV, exported functions, and PATH bash/python discovery (including on GNU Make 3.81), and rejects mixed goals.
expect_fail_with 'must be invoked alone' make -C "$repo" check release-crate-dry-run
mkdir -p "$repo/dist/crates"
cp "$records/"* "$repo/dist/crates/"
(
	# shellcheck disable=SC2317,SC2329
	compgen() { touch "$fixture_dir/poisoned"; builtin compgen "$@"; }
	export -f compgen
	unset PYTHON RECORDPRIMS_CRATE_RECORDS
	out="$(BASH_ENV="$fixture_dir/bashenv/rc.sh" ENV="$fixture_dir/bashenv/rc.sh" PATH="::bin:../outside:$sib_wt/bin:$fixture_dir/ext-links:$PATH" \
		make -C "$repo" release-crate-dry-run </dev/null 2>&1 || true)"
	grep -q 'does not match this release' <<<"$out" || { echo "error: unexpected make output: $out" >&2; exit 1; }
)
rm -rf "$repo/dist"
[[ ! -e "$fixture_dir/poisoned" ]]
expect_fail_with 'usage: release-crate-publish.sh' "$repo/scripts/release-crate-publish.sh" --publish </dev/null
expect_fail_with 'both --registry-index and --registry-dl' "$repo/scripts/release-crate-publish.sh" --registry-index "$index" recordprims </dev/null
expect_fail_with 'unset CARGO_REGISTRY_TOKEN' env CARGO_REGISTRY_TOKEN=x \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" --publish recordprims </dev/null
expect_fail_with 'Cargo source or command environment overrides' env LD_AUDIT=/synthetic.so \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" recordprims </dev/null
expect_fail_with 'RUSTUP_HOME must be an existing non-symlink absolute directory' env RUSTUP_HOME=relative/rustup \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" recordprims </dev/null
expect_fail_with 'local maintainer step, never CI' env CI=true \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" --publish recordprims </dev/null

# In-repo gitignored token file and in-repo provider log are refused.
printf 'dummy-token\n' >"$repo/.ignored-secret"
expect_fail_with 'must be outside this repository' env RECORDPRIMS_CARGO_TOKEN_FILE="$repo/.ignored-secret" \
	RECORDPRIMS_CRATE_PUBLISH_CONFIRM="recordprims@$version:$digest" \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" --publish recordprims </dev/null
rm -f "$repo/.ignored-secret"
expect_fail_with 'RECORDPRIMS_CARGO_PROVIDER_LOG must be outside' env RECORDPRIMS_CARGO_PROVIDER_LOG="$repo/provider.log" \
	RECORDPRIMS_CRATE_PUBLISH_CONFIRM="recordprims@$version:$digest" \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" --publish recordprims </dev/null

# Production crates.io authority gates (without --registry-index): preflight, immutable GitHub Release, numeric CI run_id, live run_attempt, and live CI artifact binding (PDR-0011 §2).
mkdir -p "$fixture_dir/stub-gh"
cat >"$fixture_dir/stub-gh/gh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
case "${2:-}" in
"repos/3leaps/recordprims/releases/tags/"*)
	printf '%s\n' "${STUB_RELEASE_JSON:-}" ;;
"repos/3leaps/recordprims/actions/runs/7/artifacts?per_page=100")
	printf '%s\n' "${STUB_ARTIFACTS_JSON:-}" ;;
"repos/3leaps/recordprims/actions/artifacts/9001/zip")
	cat "${STUB_ARTIFACT_ZIP:?}" ;;
"repos/3leaps/recordprims/actions/runs/"*)
	if [[ "$*" == *"--jq .run_attempt"* ]]; then
		printf '%s\n' "${STUB_LIVE_ATTEMPT:-2}"
	else
		printf '%s\n' "${STUB_RUN_JSON:-}"
	fi ;;
*) exit 1 ;;
esac
SH
chmod +x "$fixture_dir/stub-gh/gh"
prod_publish() {
	(cd "$repo" && env "$@" PATH="$fixture_dir/stub-gh:$PATH" "$repo/scripts/release-crate-publish.sh" --publish recordprims </dev/null)
}
world_tmp="$fixture_dir/world-tmp"
mkdir -p "$world_tmp/sub"
chmod 0777 "$world_tmp"
chmod 0700 "$world_tmp/sub"
expect_fail_with 'TMPDIR has a world-writable ancestor' prod_publish TMPDIR="$world_tmp/sub"
chmod 0700 "$world_tmp"
expect_fail_with 'simulated preflight failure' prod_publish PREFLIGHT_FAIL=1
expect_fail_with 'publish the immutable GitHub release' prod_publish STUB_RELEASE_JSON='{"message":"Not Found"}'
expect_fail_with 'publish the immutable GitHub release' prod_publish STUB_RELEASE_JSON="{\"tag_name\":\"$tag\",\"target_commitish\":\"$commit\",\"draft\":true,\"prerelease\":false,\"immutable\":true}"
expect_fail_with 'publish the immutable GitHub release' prod_publish STUB_RELEASE_JSON="{\"tag_name\":\"$tag\",\"target_commitish\":\"$commit\",\"draft\":false,\"prerelease\":false,\"immutable\":false}"
# With immutable release valid, a local record (run_id="local", registry="testreg") is refused for crates-io.
valid_rel="{\"tag_name\":\"$tag\",\"target_commitish\":\"$commit\",\"draft\":false,\"prerelease\":false,\"immutable\":true}"
expect_fail_with 'does not match this release' prod_publish STUB_RELEASE_JSON="$valid_rel"
cp "$records/recordprims.identity.json" "$fixture_dir/held.json"
"$PYTHON_BIN" -I -B - "$records/recordprims.identity.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1])); r["registry"] = "crates-io"; json.dump(r, open(sys.argv[1], "w"))
PY
# Still has run_id="local" -> refused by release-crate-record.py for crates-io!
expect_fail_with 'does not match this release' prod_publish STUB_RELEASE_JSON="$valid_rel"
# Set numeric run_id=7, run_attempt=2: without matching recordprims.artifact.json, refused!
"$PYTHON_BIN" -I -B - "$records/recordprims.identity.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1])); r["registry"] = "crates-io"; r["run_id"] = "7"; r["run_attempt"] = "2"
json.dump(r, open(sys.argv[1], "w"), indent=2, sort_keys=True)
PY
valid_run="{\"status\":\"completed\",\"conclusion\":\"success\",\"event\":\"push\",\"head_sha\":\"$commit\",\"head_branch\":\"$tag\",\"path\":\".github/workflows/release.yml\",\"run_attempt\":2}"
expect_fail_with 'no matching CI artifact binding' prod_publish STUB_RELEASE_JSON="$valid_rel" STUB_RUN_JSON="$valid_run"

# Build artifact metadata + live zip, then verify: (a) moved run attempt, (b) valid run with no matching remote artifact, and (c) remote artifact zip differing from local files are all refused.
art_zip_sha="$("$PYTHON_BIN" -I -B - "$records" "$fixture_dir/live-art.zip" "$fixture_dir/tampered-art.zip" "$version" "$tag" "$(git -C "$repo" rev-parse "refs/tags/$tag")" "$commit" <<'PYMKART'
import hashlib, json, os, sys, zipfile

records_dir, good_zip, bad_zip, version, tag, obj, commit = sys.argv[1:]
rec_path = os.path.join(records_dir, "recordprims.identity.json")
crate_path = os.path.join(records_dir, f"recordprims-{version}.crate")
rec_bytes = open(rec_path, "rb").read()
crate_bytes = open(crate_path, "rb").read()
rec = json.loads(rec_bytes.decode("utf-8"))
with zipfile.ZipFile(good_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    zf.writestr(f"recordprims-{version}.crate", crate_bytes)
    zf.writestr("recordprims.identity.json", rec_bytes)
with zipfile.ZipFile(bad_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    zf.writestr(f"recordprims-{version}.crate", crate_bytes + b"different")
    zf.writestr("recordprims.identity.json", rec_bytes)
good_sha = hashlib.sha256(open(good_zip, "rb").read()).hexdigest()
bad_sha = hashlib.sha256(open(bad_zip, "rb").read()).hexdigest()
meta = {
    "format": "recordprims-crate-artifact/v0",
    "repository": "3leaps/recordprims",
    "tag": tag,
    "object": obj,
    "commit": commit,
    "workflow_sha256": rec["workflow_sha256"],
    "crate": "recordprims",
    "version": version,
    "run_id": "7",
    "run_attempt": "2",
    "artifact_id": 9001,
    "artifact_name": "crate-recordprims",
    "artifact_sha256": good_sha,
    "record_sha256": hashlib.sha256(rec_bytes).hexdigest(),
    "crate_sha256": hashlib.sha256(crate_bytes).hexdigest(),
}
with open(os.path.join(records_dir, "recordprims.artifact.json"), "w", encoding="utf-8") as h:
    json.dump(meta, h, indent=2, sort_keys=True)
    h.write("\n")
print(f"{good_sha} {bad_sha}")
PYMKART
)"
good_zip_sha="${art_zip_sha%% *}"
bad_zip_sha="${art_zip_sha#* }"
expect_fail_with 'CI verification run is not a current successful' prod_publish STUB_RELEASE_JSON="$valid_rel" \
	STUB_RUN_JSON="{\"status\":\"completed\",\"conclusion\":\"success\",\"event\":\"push\",\"head_sha\":\"$commit\",\"head_branch\":\"$tag\",\"path\":\".github/workflows/release.yml\",\"run_attempt\":3}"
# Valid run, but run has no matching artifact -> refused!
expect_fail_with 'no matching CI artifact on the release.yml run' prod_publish STUB_RELEASE_JSON="$valid_rel" \
	STUB_RUN_JSON="$valid_run" STUB_ARTIFACTS_JSON='{"total_count":0,"artifacts":[]}'
# Valid run, but remote artifact digest/contents differ from local pair -> refused!
expect_fail_with 'no matching CI artifact on the release.yml run' prod_publish STUB_RELEASE_JSON="$valid_rel" \
	STUB_RUN_JSON="$valid_run" \
	STUB_ARTIFACTS_JSON="{\"total_count\":1,\"artifacts\":[{\"id\":9001,\"name\":\"crate-recordprims\",\"expired\":false,\"digest\":\"sha256:$bad_zip_sha\",\"workflow_run\":{\"id\":7,\"head_sha\":\"$commit\"}}]}" \
	STUB_ARTIFACT_ZIP="$fixture_dir/tampered-art.zip"
expect_fail_with 'downloaded CI verification artifact failed validation' prod_publish STUB_RELEASE_JSON="$valid_rel" \
	STUB_RUN_JSON="$valid_run" \
	STUB_ARTIFACTS_JSON="{\"total_count\":1,\"artifacts\":[{\"id\":9001,\"name\":\"crate-recordprims\",\"expired\":false,\"digest\":\"sha256:$good_zip_sha\",\"workflow_run\":{\"id\":7,\"head_sha\":\"$commit\"}}]}" \
	STUB_ARTIFACT_ZIP="$fixture_dir/tampered-art.zip"
rm -f "$records/recordprims.artifact.json"
cp "$fixture_dir/held.json" "$records/recordprims.identity.json"

# Record/archive tamper controls.
cp "$records/recordprims-$version.crate" "$fixture_dir/held.crate"
printf 'x' >>"$records/recordprims-$version.crate"
expect_fail_with 'does not match this release' publish recordprims </dev/null
cp "$fixture_dir/held.crate" "$records/recordprims-$version.crate"
"$PYTHON_BIN" -I -B - "$records/recordprims.identity.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1])); r["commit"] = "0" * 40; json.dump(r, open(sys.argv[1], "w"))
PY
expect_fail_with 'does not match this release' publish recordprims </dev/null
cp "$fixture_dir/held.json" "$records/recordprims.identity.json"
[[ "$(puts)" == 0 ]]

"$PYTHON_BIN" -I -B - "$records/recordprims.identity.json" "$records/recordprims-$version.crate" <<'PY'
import hashlib, json, sys
open(sys.argv[2], "ab").write(b"other bytes")
r = json.load(open(sys.argv[1])); r["sha256"] = hashlib.sha256(open(sys.argv[2], "rb").read()).hexdigest()
json.dump(r, open(sys.argv[1], "w"))
PY
expect_fail_with 'package differs from the CI-verified archive' publish --publish recordprims </dev/null
cp "$fixture_dir/held.json" "$records/recordprims.identity.json"
cp "$fixture_dir/held.crate" "$records/recordprims-$version.crate"
[[ "$(puts)" == 0 ]]

# Credential provider controls (including multiline token refusal).
prov="$fixture_root/scripts/release-cargo-provider.py"
printf '{"index-url":"%s","name":"recordprims","vers":"%s","cksum":"%s"}' "$index" "$version" "$digest" >"$fixture_dir/approval.json"
ask() { printf '%s\n' "$1" | RECORDPRIMS_CARGO_APPROVAL="$fixture_dir/approval.json" RECORDPRIMS_CARGO_TOKEN_FILE="${2:-$fixture_dir/token}" \
	"$PYTHON_BIN" -I -B "$prov" --cargo-plugin | tail -1; }
reg="{\"index-url\":\"$index\",\"name\":\"testreg\"}"
[[ "$(ask "{\"v\":1,\"registry\":$reg,\"kind\":\"get\",\"operation\":\"publish\",\"name\":\"recordprims\",\"vers\":\"$version\",\"cksum\":\"$digest\"}")" == *'"token": "dummy-token"'* ]]
printf 'line1\nline2\n' >"$fixture_dir/bad-token"
expect_fail_with 'empty or malformed token' env RECORDPRIMS_CARGO_APPROVAL="$fixture_dir/approval.json" RECORDPRIMS_CARGO_TOKEN_FILE="$fixture_dir/bad-token" \
	"$PYTHON_BIN" -I -B "$prov" --cargo-plugin <<<"{\"v\":1,\"registry\":$reg,\"kind\":\"get\",\"operation\":\"publish\",\"name\":\"recordprims\",\"vers\":\"$version\",\"cksum\":\"$digest\"}"
for request in \
	"{\"v\":1,\"registry\":$reg,\"kind\":\"get\",\"operation\":\"publish\",\"name\":\"recordprims\",\"vers\":\"$version\",\"cksum\":\"$(printf '%064d' 0)\"}" \
	"{\"v\":1,\"registry\":$reg,\"kind\":\"get\",\"operation\":\"publish\",\"name\":\"other\",\"vers\":\"$version\",\"cksum\":\"$digest\"}" \
	"{\"v\":1,\"registry\":{\"index-url\":\"https://github.com/rust-lang/crates.io-index\"},\"kind\":\"get\",\"operation\":\"publish\",\"name\":\"recordprims\",\"vers\":\"$version\",\"cksum\":\"$digest\"}" \
	"{\"v\":1,\"registry\":$reg,\"kind\":\"get\",\"operation\":\"yank\",\"name\":\"recordprims\",\"vers\":\"$version\"}" \
	"{\"v\":1,\"registry\":$reg,\"kind\":\"login\"}"; do
	[[ "$(ask "$request")" == *'"Err"'* ]] || { echo "error: provider released a token for $request" >&2; exit 1; }
done
[[ "$(ask "{\"v\":1,\"registry\":$reg,\"kind\":\"get\",\"operation\":\"read\"}")" != *dummy-token* ]]

# Confirmation required without TTY.
expect_fail_with 'recordprims not confirmed' publish --publish recordprims </dev/null
# shellcheck disable=SC2016
expect_fail_with 'recordprims not confirmed' env RECORDPRIMS_CRATE_PUBLISH_CONFIRM="recordprims@$version:$(printf '%064d' 0)" \
	bash -c 'cd "$1" && PATH="bin:$PATH" scripts/release-crate-publish.sh --registry-index "$2" --registry-dl "$3" --publish recordprims' _ "$repo" "$index" "$dl" </dev/null
[[ "$(puts)" == 0 ]]
export RECORDPRIMS_CRATE_PUBLISH_CONFIRM="recordprims@$version:$digest"

# Real publication against loopback test registry.
export RECORDPRIMS_CARGO_PROVIDER_LOG="$fixture_dir/provider.log"
publish --publish recordprims </dev/null >"$fixture_dir/out" 2>&1 || { cat "$fixture_dir/out" >&2; exit 1; }
grep -q "published and verified ($digest)" "$fixture_dir/out"
[[ "$(puts)" -ge 1 ]]
[[ ! -e "$fixture_dir/poisoned" ]]
"$PYTHON_BIN" -I -B - "$fixture_dir/provider.log" "$digest" <<'PY'
import json, sys
records = [json.loads(line) for line in open(sys.argv[1])]
ops = [(r["operation"], r["decision"]) for r in records]
assert ops == [("read", "placeholder"), ("publish", "released")], ops
assert records[1]["cksum"] == sys.argv[2], records[1]
PY
"$PYTHON_BIN" -I -B - "$registry/requests.log" <<'PY'
import json, sys
for line in open(sys.argv[1]):
    r = json.loads(line)
    if r["m"] == "GET":
        assert r["auth"] in (None, ""), r
    if r["m"] == "PUT":
        assert r["auth"] == "dummy-token", r
    if r["p"].startswith("/dl/"):
        assert "recordprims-release-verify/1.0" in (r.get("ua") or ""), r
PY
outcome_journal="$repo/dist/crate-outcomes/testreg-recordprims-$version.outcome.json"
cmp -s "$registry/crates/recordprims-$version.crate" "$records/recordprims-$version.crate"
[[ "$(jq -r .status "$outcome_journal")" == "complete" ]]
# Read-only --verify-published succeeds without any registry token, and rejects tampered journal metadata/digest.
(unset RECORDPRIMS_CARGO_TOKEN_FILE && publish --verify-published recordprims </dev/null >"$fixture_dir/verify.out" 2>&1)
grep -q "verified on registry ($digest)" "$fixture_dir/verify.out"
cp "$outcome_journal" "$fixture_dir/held.outcome.json"
"$PYTHON_BIN" -I -B - "$outcome_journal" <<'PYTAMPJ'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
d["approved_sha256"] = "0" * 64
json.dump(d, open(sys.argv[1], "w", encoding="utf-8"))
PYTAMPJ
expect_fail_with 'does not match this release identity or approved digest' env -u RECORDPRIMS_CARGO_TOKEN_FILE \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" --verify-published recordprims </dev/null
expect_fail_with 'does not match this release identity or approved digest' publish --publish recordprims </dev/null
cp "$fixture_dir/held.outcome.json" "$outcome_journal"
expect_fail_with 'unresolved or completed publication outcome \(complete\)' publish --publish recordprims </dev/null
rm -f "$outcome_journal"
expect_fail_with 'already on the index' publish --publish recordprims </dev/null

# Sparse-index checksum mismatch control (wrong-index-cksum -> published-but-verification-failed).
kill "$registry_pid"
wait "$registry_pid" 2>/dev/null || true
registry="$fixture_dir/registry-badcksum"
mkdir -p "$registry"
touch "$registry/wrong-index-cksum"
"$PYTHON_BIN" -I -B "$fixture_root/scripts/test-registry.py" "$registry" 0 dummy-token >/dev/null 2>&1 &
registry_pid=$!
for _ in $(seq 1 50); do [[ -f "$registry/ready" ]] && break; sleep 0.1; done
port="$(cat "$registry/ready")"
index="sparse+http://127.0.0.1:$port/index/"
dl="http://127.0.0.1:$port/dl"
rm -f "$fixture_dir/provider.log" "$outcome_journal"
expect_fail_with 'index checksum for recordprims differs.*published-but-verification-failed' publish --publish recordprims </dev/null
[[ "$(jq -r .status "$outcome_journal")" == "published-but-verification-failed" ]]
expect_fail_with 'unresolved or completed publication outcome \(published-but-verification-failed\)' publish --publish recordprims </dev/null
expect_fail_with 'investigate before clearing' env -u RECORDPRIMS_CARGO_TOKEN_FILE \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" --verify-published recordprims </dev/null

# Corrupt download control -> fails after upload with published-but-verification-failed.
kill "$registry_pid"
wait "$registry_pid" 2>/dev/null || true
registry="$fixture_dir/registry-corruptdl"
mkdir -p "$registry"
touch "$registry/corrupt-downloads"
"$PYTHON_BIN" -I -B "$fixture_root/scripts/test-registry.py" "$registry" 0 dummy-token >/dev/null 2>&1 &
registry_pid=$!
for _ in $(seq 1 50); do [[ -f "$registry/ready" ]] && break; sleep 0.1; done
port="$(cat "$registry/ready")"
index="sparse+http://127.0.0.1:$port/index/"
dl="http://127.0.0.1:$port/dl"
rm -f "$fixture_dir/provider.log" "$outcome_journal"
expect_fail_with 'published recordprims archive differs.*published-but-verification-failed' publish --publish recordprims </dev/null
[[ "$(jq -r .status "$outcome_journal")" == "published-but-verification-failed" ]]

# Download failure after confirmed index match (P3): reports published-but-verification-failed with download error detail, blocks --publish retry, and recovers via read-only --verify-published once reachable.
kill "$registry_pid"
wait "$registry_pid" 2>/dev/null || true
registry="$fixture_dir/registry-faildl"
mkdir -p "$registry"
touch "$registry/fail-downloads"
"$PYTHON_BIN" -I -B "$fixture_root/scripts/test-registry.py" "$registry" 0 dummy-token >/dev/null 2>&1 &
registry_pid=$!
for _ in $(seq 1 50); do [[ -f "$registry/ready" ]] && break; sleep 0.1; done
port="$(cat "$registry/ready")"
index="sparse+http://127.0.0.1:$port/index/"
dl="http://127.0.0.1:$port/dl"
rm -f "$fixture_dir/provider.log" "$outcome_journal"
expect_fail_with 'could not download the published recordprims archive.*503.*published-but-verification-failed' publish --publish recordprims </dev/null
[[ "$(jq -r '.status + ":" + .reason' "$outcome_journal")" == "published-but-verification-failed:download-failed" ]]
[[ -n "$(jq -r .detail "$outcome_journal")" ]]
expect_fail_with 'unresolved or completed publication outcome \(published-but-verification-failed\)' publish --publish recordprims </dev/null
rm -f "$registry/fail-downloads"
(unset RECORDPRIMS_CARGO_TOKEN_FILE && publish --verify-published recordprims </dev/null >"$fixture_dir/faildl-rec.out" 2>&1)
grep -q "verified on registry ($digest)" "$fixture_dir/faildl-rec.out"
[[ "$(jq -r .status "$outcome_journal")" == "complete" ]]

# Delayed index + make release-crates-clean survival control (PDR-0011 §5):
# records outcome-unknown in dist/crate-outcomes, survives make release-crates-clean + refetch, blocks blind retry while index is still absent, and reconciles via --verify-published once indexed.
kill "$registry_pid"
wait "$registry_pid" 2>/dev/null || true
registry="$fixture_dir/registry-delayed"
mkdir -p "$registry"
touch "$registry/delay-index"
"$PYTHON_BIN" -I -B "$fixture_root/scripts/test-registry.py" "$registry" 0 dummy-token >/dev/null 2>&1 &
registry_pid=$!
for _ in $(seq 1 50); do [[ -f "$registry/ready" ]] && break; sleep 0.1; done
port="$(cat "$registry/ready")"
index="sparse+http://127.0.0.1:$port/index/"
dl="http://127.0.0.1:$port/dl"
rm -f "$fixture_dir/provider.log" "$outcome_journal"
mkdir -p "$repo/dist/crates"
cp "$records/"* "$repo/dist/crates/"
expect_fail_with 'did not appear on the index within the wait window.*status: outcome-unknown' \
	env RECORDPRIMS_INDEX_WAIT_TRIES=2 RECORDPRIMS_INDEX_WAIT_SECONDS=0.1 \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" --publish recordprims </dev/null
[[ "$(jq -r '.status + ":" + .approved_sha256' "$outcome_journal")" == "outcome-unknown:$digest" ]]
puts_after_delayed="$(puts)"
[[ "$puts_after_delayed" -ge 1 ]]
# Run make release-crates-clean + re-stage dist/crates while index is still absent -> journal in dist/crate-outcomes survives and blocks retry!
make -C "$repo" release-crates-clean >/dev/null
[[ ! -d "$repo/dist/crates" && -f "$outcome_journal" ]]
mkdir -p "$repo/dist/crates"
cp "$records/"* "$repo/dist/crates/"
expect_fail_with 'unresolved or completed publication outcome \(outcome-unknown\)' \
	env -u RECORDPRIMS_CRATE_RECORDS \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" --publish recordprims </dev/null
rm -rf "$repo/dist/crates"
[[ "$(puts)" == "$puts_after_delayed" ]]
expect_fail_with 'not on the index yet \(status: outcome-unknown' env -u RECORDPRIMS_CARGO_TOKEN_FILE \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" --verify-published recordprims </dev/null
"$PYTHON_BIN" -I -B - "$registry/delayed.line" <<'PYFLUSH'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
with open(d["path"], "a", encoding="utf-8") as h:
    h.write(d["line"])
PYFLUSH
(unset RECORDPRIMS_CARGO_TOKEN_FILE && publish --verify-published recordprims </dev/null >"$fixture_dir/delayed.out" 2>&1)
grep -q "verified on registry ($digest)" "$fixture_dir/delayed.out"
[[ "$(jq -r .status "$outcome_journal")" == "complete" ]]

# Pre-Cargo crash/SIGKILL + shared external provider log preservation & isolation controls:
kill "$registry_pid"
wait "$registry_pid" 2>/dev/null || true
registry="$fixture_dir/registry-inprog"
mkdir -p "$registry" "$fixture_dir/hang-put"
cat >"$fixture_dir/hang-put/hang.py" <<'PYHANG'
import http.server, json, os, sys, time
port_file, entered_file, drop_file, fail_cfg_file = sys.argv[1:5]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/index/config.json":
            if os.path.exists(fail_cfg_file):
                self.send_response(500); self.send_header("Content-Length", "0"); self.end_headers(); return
            b = json.dumps({"dl": f"http://127.0.0.1:{BOUND}/dl/{{crate}}/{{crate}}-{{version}}.crate", "api": f"http://127.0.0.1:{BOUND}"}).encode()
            self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b); return
        self.send_response(404); self.send_header("Content-Length", "0"); self.end_headers()
    def do_PUT(self):
        open(entered_file, "w").write("in-put")
        for _ in range(300):
            if os.path.exists(drop_file):
                self.close_connection = True
                return
            time.sleep(0.1)
    def log_message(self, *a): pass
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
BOUND = srv.server_address[1]
open(port_file, "w").write(str(BOUND))
srv.serve_forever()
PYHANG
"$PYTHON_BIN" -I -B "$fixture_dir/hang-put/hang.py" "$fixture_dir/hang-put/ready" "$fixture_dir/hang-put/entered" "$fixture_dir/hang-put/drop" "$fixture_dir/hang-put/fail-cfg" >/dev/null 2>&1 &
hang_pid=$!
for _ in $(seq 1 50); do [[ -f "$fixture_dir/hang-put/ready" ]] && break; sleep 0.1; done
hang_port="$(cat "$fixture_dir/hang-put/ready")"
hang_index="sparse+http://127.0.0.1:$hang_port/index/"
hang_dl="http://127.0.0.1:$hang_port/dl"

# (1) Pre-existing external RECORDPRIMS_CARGO_PROVIDER_LOG with a prior "released" entry is preserved intact
# and cannot misclassify a new attempt whose Cargo fails before token release (stays not-published via private receipt).
shared_log="$fixture_dir/shared-audit.log"
prior_line='{"kind":"get","operation":"publish","name":"recordprims","vers":"0.0.9","cksum":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","index-url":"https://example.invalid/index","decision":"released"}'
printf '%s\n' "$prior_line" >"$shared_log"
touch "$fixture_dir/hang-put/fail-cfg"
rm -f "$outcome_journal"
expect_fail_with 'before credentials were released \(status: not-published\)' \
	env RECORDPRIMS_CARGO_PROVIDER_LOG="$shared_log" \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$hang_index" --registry-dl "$hang_dl" --publish recordprims </dev/null
[[ "$(head -n 1 "$shared_log")" == "$prior_line" ]]
[[ "$(jq -r '.status + ":" + (.token_released|tostring)' "$outcome_journal")" == "not-published:false" ]]
rm -f "$fixture_dir/hang-put/fail-cfg"

# (2) Re-claiming the not-published journal succeeds, and a concurrent loser sharing RECORDPRIMS_CARGO_PROVIDER_LOG
# neither truncates the external log nor touches the in-flight winner's private receipt:
printf '%s\n' "$prior_line" >"$fixture_dir/provider.log"
"$repo/scripts/release-crate-publish.sh" --registry-index "$hang_index" --registry-dl "$hang_dl" --publish recordprims </dev/null >"$fixture_dir/winner.out" 2>&1 &
pub_pid=$!
for _ in $(seq 1 100); do [[ -f "$fixture_dir/hang-put/entered" ]] && break; sleep 0.1; done
[[ -f "$fixture_dir/hang-put/entered" ]] || { echo 'error: Cargo PUT was not reached' >&2; kill -9 "$pub_pid" "$hang_pid" 2>/dev/null || true; exit 1; }
# Concurrent loser sharing RECORDPRIMS_CARGO_PROVIDER_LOG fails on existing outcome-unknown guard without truncating provider.log or winner receipt:
expect_fail_with 'unresolved or completed publication outcome \(outcome-unknown\)' \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$hang_index" --registry-dl "$hang_dl" --publish recordprims </dev/null
[[ "$(head -n 1 "$fixture_dir/provider.log")" == "$prior_line" ]]
grep -q '"decision": "released"' "$fixture_dir/provider.log"
# Drop the PUT connection so the winner fails Cargo AFTER releasing credentials -> winner still classifies as outcome-unknown (not not-published)!
touch "$fixture_dir/hang-put/drop"
wait "$pub_pid" && { echo 'error: interrupted winner unexpectedly succeeded' >&2; exit 1; }
grep -q 'after releasing credentials (status: outcome-unknown' "$fixture_dir/winner.out"
[[ "$(jq -r '.status + ":" + (.token_released|tostring)' "$outcome_journal")" == "outcome-unknown:true" ]]
# Now test hard SIGKILL mid-PUT leaving outcome-unknown:upload-in-progress on disk:
rm -f "$fixture_dir/hang-put/entered" "$fixture_dir/hang-put/drop" "$outcome_journal"
"$repo/scripts/release-crate-publish.sh" --registry-index "$hang_index" --registry-dl "$hang_dl" --publish recordprims </dev/null >/dev/null 2>&1 &
pub_pid=$!
for _ in $(seq 1 100); do [[ -f "$fixture_dir/hang-put/entered" ]] && break; sleep 0.1; done
[[ -f "$fixture_dir/hang-put/entered" ]] || { echo 'error: second Cargo PUT was not reached' >&2; kill -9 "$pub_pid" "$hang_pid" 2>/dev/null || true; exit 1; }
kill -9 "$pub_pid" 2>/dev/null || true
wait "$pub_pid" 2>/dev/null || true
kill "$hang_pid" 2>/dev/null || true
wait "$hang_pid" 2>/dev/null || true
[[ "$(head -n 1 "$fixture_dir/provider.log")" == "$prior_line" ]]
[[ "$(jq -r '.status + ":" + .reason' "$outcome_journal")" == "outcome-unknown:upload-in-progress" ]]
expect_fail_with 'unresolved or completed publication outcome \(outcome-unknown\)' \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$hang_index" --registry-dl "$hang_dl" --publish recordprims </dev/null

# Interrupted upload controls (PDR-0011 §5):
# (a) Connection dropped before server stores package -> records outcome-unknown, blocks blind retry, --verify-published reports not on index yet.
registry="$fixture_dir/registry-drop-before"
mkdir -p "$registry"
touch "$registry/drop-before-store"
"$PYTHON_BIN" -I -B "$fixture_root/scripts/test-registry.py" "$registry" 0 dummy-token >/dev/null 2>&1 &
registry_pid=$!
for _ in $(seq 1 50); do [[ -f "$registry/ready" ]] && break; sleep 0.1; done
port="$(cat "$registry/ready")"
index="sparse+http://127.0.0.1:$port/index/"
dl="http://127.0.0.1:$port/dl"
rm -f "$fixture_dir/provider.log" "$outcome_journal"
expect_fail_with 'after releasing credentials \(status: outcome-unknown' publish --publish recordprims </dev/null
[[ "$(jq -r .status "$outcome_journal")" == "outcome-unknown" ]]
expect_fail_with 'unresolved or completed publication outcome \(outcome-unknown\)' publish --publish recordprims </dev/null
expect_fail_with 'not on the index yet \(status: outcome-unknown' env -u RECORDPRIMS_CARGO_TOKEN_FILE \
	"$repo/scripts/release-crate-publish.sh" --registry-index "$index" --registry-dl "$dl" --verify-published recordprims </dev/null

# (b) Server stored package & index, then dropped response -> --publish still exits non-zero with outcome-unknown, blocks blind retry, and --verify-published reconciles to complete.
kill "$registry_pid"
wait "$registry_pid" 2>/dev/null || true
registry="$fixture_dir/registry-drop-after"
mkdir -p "$registry"
touch "$registry/drop-after-store"
"$PYTHON_BIN" -I -B "$fixture_root/scripts/test-registry.py" "$registry" 0 dummy-token >/dev/null 2>&1 &
registry_pid=$!
for _ in $(seq 1 50); do [[ -f "$registry/ready" ]] && break; sleep 0.1; done
port="$(cat "$registry/ready")"
index="sparse+http://127.0.0.1:$port/index/"
dl="http://127.0.0.1:$port/dl"
rm -f "$fixture_dir/provider.log" "$outcome_journal"
expect_fail_with 'after releasing credentials \(status: outcome-unknown' publish --publish recordprims </dev/null
[[ "$(jq -r .status "$outcome_journal")" == "outcome-unknown" ]]
expect_fail_with 'unresolved or completed publication outcome \(outcome-unknown\)' publish --publish recordprims </dev/null
(unset RECORDPRIMS_CARGO_TOKEN_FILE && publish --verify-published recordprims </dev/null >"$fixture_dir/drop-after.out" 2>&1)
grep -q "verified on registry ($digest)" "$fixture_dir/drop-after.out"
[[ "$(jq -r .status "$outcome_journal")" == "complete" ]]

echo '[ok] release-crate-publish controls: pre/post verify digest, live CI artifact binding, zero-compile match, digest-gated provider, delayed-index & interrupted-upload recovery'
