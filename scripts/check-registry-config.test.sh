#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Cargo configuration that substitutes sources or names a program for Cargo to
# run is refused, in the environment, in configuration files, and in the
# tagged source tree. Hermetic: runs under env -i so ambient CARGO_*/RUST*/LD_*
# variables never pollute controls.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"
PYTHON_BIN="${PYTHON:-python3}"
export PYTHONDONTWRITEBYTECODE=1

"$PYTHON_BIN" -I -B - "$root/scripts/check-registry-config.py" <<'PY'
import importlib.util
import sys

spec = importlib.util.spec_from_file_location("registry_config", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
module.validate(
    {
        "build": {"jobs": 2},
        "registry": {"token": "synthetic"},
        "net": {"retry": 3},
        "registries": {"crates-io": {"token": "synthetic"}},
    },
    {
        "CARGO_REGISTRY_TOKEN": "synthetic",
        "CARGO_REGISTRIES_CRATES_IO_TOKEN": "synthetic",
        "CARGO_TERM_COLOR": "always",
        "RUSTUP_HOME": "/usr/local/rustup",
    },
)
for config, env in [
    ({"patch": {"crates-io": {}}}, {}),
    ({"paths": ["synthetic"]}, {}),
    ({"source": {"crates-io": {"replace-with": "other"}}}, {}),
    ({"replace": {}}, {}),
    ({"include": ["other.toml"]}, {}),
    ({"registries": {"crates-io": {"index": "synthetic"}}}, {}),
    ({}, {"CARGO_REGISTRIES_CRATES_IO_INDEX": "synthetic"}),
    ({"env": {"CARGO_REGISTRY_INDEX": "synthetic"}}, {}),
    ({"build": {"rustc-wrapper": "scripts/wrapper"}}, {}),
    ({"build": {"rustc": "/synthetic/rustc"}}, {}),
    ({"build": {"target-dir": "elsewhere"}}, {}),
    ({"target": {"x86_64-unknown-linux-gnu": {"linker": "scripts/linker"}}}, {}),
    ({"alias": {"publish": "run --bin synthetic"}}, {}),
    ({"registry": {"credential-provider": "scripts/provider"}}, {}),
    ({"registry": {"global-credential-providers": ["scripts/provider"]}}, {}),
    ({"unstable": {}}, {}),
    ({}, {"RUSTC_WRAPPER": "synthetic"}),
    ({}, {"RUSTUP_TOOLCHAIN": "nightly"}),
    ({}, {"RUSTUP_HOME": "relative/rustup"}),
    ({}, {"RUSTFLAGS": "-C linker=/synthetic"}),
    ({}, {"CARGO_ENCODED_RUSTFLAGS": "-Clinker=/synthetic"}),
    ({}, {"LD_PRELOAD": "/synthetic.so"}),
    ({}, {"LD_AUDIT": "/synthetic.so"}),
    ({}, {"DYLD_INSERT_LIBRARIES": "/synthetic.dylib"}),
    ({}, {"DYLD_FALLBACK_LIBRARY_PATH": "/synthetic"}),
    ({}, {"CARGO_ENV_PATH": "/synthetic"}),
]:
    try:
        module.validate(config, env)
    except ValueError:
        continue
    raise SystemExit(f"error: Cargo override accepted: {config} {env}")
PY

# Choose a scratch base that has no ancestor .cargo directory (avoids false
# positives if TMPDIR happens to lie under a $HOME that holds ~/.cargo).
scratch_base="${TMPDIR:-/tmp}"
if "$PYTHON_BIN" -I -B - "$scratch_base" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]).resolve()
sys.exit(0 if any((d / ".cargo").exists() for d in [p, *p.parents]) else 1)
PY
then
	scratch_base="/tmp"
fi
scratch="$(cd "$(mktemp -d "${scratch_base%/}/recordprims-regcfg.XXXXXX")" && pwd -P)"
trap 'rm -rf "$scratch"' EXIT
mkdir -p "$scratch/user-home" "$scratch/home" "$scratch/clean-home"

run_clean() {
	local envs=()
	while [[ $# -gt 0 && "$1" == *=* ]]; do
		envs+=("$1")
		shift
	done
	env -i PATH="$PATH" HOME="$scratch/user-home" ${envs[@]+"${envs[@]}"} \
		"$PYTHON_BIN" -I -B "$root/scripts/check-registry-config.py" "$@"
}
expect_refused_with() {
	local pattern="$1"
	shift
	if "$@" >"$scratch/output" 2>&1; then
		echo "error: expected refusal ($pattern): $*" >&2
		cat "$scratch/output" >&2
		exit 1
	fi
	grep -q -- "$pattern" "$scratch/output" || {
		echo "error: refusal missed '$pattern': $*" >&2
		cat "$scratch/output" >&2
		exit 1
	}
}

printf 'paths=["synthetic"]\n' >"$scratch/home/config.toml"
expect_refused_with 'patch/source overrides are forbidden' run_clean CARGO_HOME="$scratch/home"
printf '[build]\nrustc-wrapper = "/synthetic/wrapper"\n' >"$scratch/home/config.toml"
expect_refused_with 'Cargo build configuration may not name a program' run_clean CARGO_HOME="$scratch/home"
expect_refused_with 'Cargo home must be absolute' run_clean CARGO_HOME=relative

source_tree="$scratch/source"
mkdir -p "$source_tree/crates/recordprims"
cp "$root/Cargo.toml" "$source_tree/"
printf '[package]\nname = "recordprims"\n' >"$source_tree/crates/recordprims/Cargo.toml"
run_clean CARGO_HOME="$scratch/clean-home" --source-root "$source_tree" >/dev/null

mkdir -p "$source_tree/.cargo"
printf '[net]\nretry = 1\n' >"$source_tree/.cargo/config.toml"
expect_refused_with 'may not carry Cargo configuration' run_clean CARGO_HOME="$scratch/clean-home" --source-root "$source_tree"
rm -rf "$source_tree/.cargo"

printf 'fn main() {}\n' >"$source_tree/crates/recordprims/build.rs"
expect_refused_with 'may not have a build script' run_clean CARGO_HOME="$scratch/clean-home" --source-root "$source_tree"
rm "$source_tree/crates/recordprims/build.rs"

nested="$scratch/shared/source"
mkdir -p "$scratch/shared/.cargo" "$nested/crates/recordprims"
cp "$source_tree/Cargo.toml" "$nested/"
printf '[package]\nname = "recordprims"\n' >"$nested/crates/recordprims/Cargo.toml"
run_clean CARGO_HOME="$scratch/clean-home" --source-root "$nested" >/dev/null
printf '[http]\nproxy = "http://127.0.0.1:9"\n' >"$scratch/shared/.cargo/config.toml"
expect_refused_with 'ancestor of the release source' run_clean CARGO_HOME="$scratch/clean-home" --source-root "$nested"

expect_refused_with 'Cargo home must be outside' run_clean CARGO_HOME="$source_tree/home" --source-root "$source_tree"
mkdir -p "$source_tree/rustup"
expect_refused_with 'RUSTUP_HOME must be outside' run_clean CARGO_HOME="$scratch/clean-home" RUSTUP_HOME="$source_tree/rustup" --source-root "$source_tree"
expect_refused_with 'Cargo source or command environment overrides' run_clean CARGO_HOME="$scratch/clean-home" RUSTC_WRAPPER=/synthetic
expect_refused_with 'Cargo source or command environment overrides' run_clean CARGO_HOME="$scratch/clean-home" LD_AUDIT=/synthetic.so
echo '[ok] Cargo configuration file and release-source controls'
