#!/bin/bash -p
# SPDX-License-Identifier: MIT OR Apache-2.0
# Publish one crate to crates.io without compiling release code on this
# machine.
#
# Usage: release-crate-publish.sh [--publish | --verify-published] CRATE
# Inputs: RECORDPRIMS_RELEASE_TAG, RECORDPRIMS_RELEASE_ANCHOR_FILE,
#   RECORDPRIMS_CRATE_RECORDS (directory from release-crates-fetch.sh), and for
#   --publish RECORDPRIMS_CARGO_TOKEN_FILE (a file outside the repository holding
#   the crates.io token; CARGO_REGISTRY_TOKEN must not be set).
# Test-only: --registry-index URL --registry-dl URL select a local loopback
# registry; a release run never passes them.
set -euo pipefail
set +x

die() {
	echo "error: $*" >&2
	exit 1
}

[[ -o privileged ]] || die 'invoke release-crate-publish.sh directly or via /bin/bash -p'
unset -v BASH_XTRACEFD BASH_ENV ENV CDPATH GLOBIGNORE LANG LANGUAGE
LC_ALL=C
export LC_ALL

script_path="${BASH_SOURCE[0]}"
script_dir="${script_path%/*}"
[[ "$script_dir" != "$script_path" ]] || script_dir="."
script_abs_dir="$(cd "$script_dir" && pwd -P)"
self_script="$script_abs_dir/${script_path##*/}"
root="$(cd "$script_abs_dir/.." && pwd -P)"

need_env_scrub=0
clean_env=()
while IFS= read -r name; do
	[[ -n "$name" ]] || continue
	case "$name" in
	LD_* | DYLD_*)
		die 'Cargo source or command environment overrides are forbidden'
		;;
	esac
	if [[ "$name" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
		clean_env+=("$name=${!name}")
	else
		need_env_scrub=1
	fi
done <<<"$(compgen -e || true)"
if [[ "$need_env_scrub" == 1 ]]; then
	exec /usr/bin/env -i ${clean_env[@]+"${clean_env[@]}"} /bin/bash -p "$self_script" "$@"
fi

# Drop any inherited export attributes on lowercase script-internal names before
# assigning sensitive paths, then capture and clear credential/python env vars.
while IFS= read -r name; do
	[[ -n "$name" ]] || continue
	case "$name" in
	*[a-z]*)
		unset -v "$name"
		;;
	esac
done <<<"$(compgen -e || true)"
unset -v requested_python token_file provider_log outcome_file_override
requested_python="${PYTHON:-}"
token_file="${RECORDPRIMS_CARGO_TOKEN_FILE:-}"
provider_log="${RECORDPRIMS_CARGO_PROVIDER_LOG:-}"
outcome_file_override="${RECORDPRIMS_CRATE_OUTCOME_FILE:-}"
unset -v RECORDPRIMS_CARGO_TOKEN_FILE RECORDPRIMS_CARGO_PROVIDER_LOG RECORDPRIMS_CRATE_OUTCOME_FILE

while IFS= read -r name; do
	[[ -n "$name" ]] || continue
	case "$name" in
	PYTHON* | GIT_* | OPENSSL_* | SSL_* | CURL_* | REQUESTS_CA_BUNDLE | HTTP_PROXY | HTTPS_PROXY | ALL_PROXY | NO_PROXY)
		unset -v "$name"
		;;
	esac
done <<<"$(compgen -e || true)"

cd "$root"

readlink_bin=""
for candidate in /usr/bin/readlink /bin/readlink; do
	if [[ -x "$candidate" ]]; then
		readlink_bin="$candidate"
		break
	fi
done
[[ -n "$readlink_bin" ]] || die 'system readlink not found'

find_bin=""
for candidate in /usr/bin/find /bin/find; do
	if [[ -x "$candidate" ]]; then
		find_bin="$candidate"
		break
	fi
done
[[ -n "$find_bin" ]] || die 'system find not found'

resolve_exe() {
	local target="$1" hops=0 dir base link
	[[ "$target" == /* ]] || return 1
	while [[ -L "$target" ]]; do
		hops=$((hops + 1))
		((hops <= 40)) || return 1
		dir="$(cd "${target%/*}" 2>/dev/null && pwd -P)" || return 1
		link="$("$readlink_bin" "$target")" || return 1
		if [[ "$link" == /* ]]; then
			target="$link"
		else
			target="$dir/$link"
		fi
	done
	[[ -f "$target" && -x "$target" ]] || return 1
	dir="$(cd "${target%/*}" 2>/dev/null && pwd -P)" || return 1
	base="${target##*/}"
	printf '%s/%s\n' "$dir" "$base"
}

# Discover the repository and all linked worktree roots using bash builtins
# only, before selecting or executing any PATH tool or Python interpreter.
repo_roots=("$root")
add_repo_root() {
	local cand="$1" existing
	[[ -n "$cand" && -d "$cand" ]] || return 0
	cand="$(cd "$cand" 2>/dev/null && pwd -P)" || return 0
	for existing in "${repo_roots[@]}"; do
		[[ "$existing" != "$cand" ]] || return 0
	done
	repo_roots+=("$cand")
}

git_entry="$root/.git"
common_git=""
if [[ -d "$git_entry" && ! -L "$git_entry" ]]; then
	common_git="$(cd "$git_entry" && pwd -P)"
elif [[ -f "$git_entry" && ! -L "$git_entry" ]]; then
	IFS= read -r gitdir_line <"$git_entry" || die 'cannot read .git gitdir pointer'
	[[ "$gitdir_line" == gitdir:\ * ]] || die 'malformed .git gitdir pointer'
	raw_gitdir="${gitdir_line#gitdir: }"
	raw_gitdir="${raw_gitdir%$'\r'}"
	[[ "$raw_gitdir" == /* ]] || raw_gitdir="$root/$raw_gitdir"
	[[ -d "$raw_gitdir" ]] || die 'missing worktree gitdir'
	wt_gitdir="$(cd "$raw_gitdir" && pwd -P)"
	if [[ -f "$wt_gitdir/commondir" && ! -L "$wt_gitdir/commondir" ]]; then
		IFS= read -r commondir_rel <"$wt_gitdir/commondir" || die 'cannot read commondir'
		commondir_rel="${commondir_rel%$'\r'}"
		if [[ "$commondir_rel" == /* ]]; then
			common_git="$(cd "$commondir_rel" && pwd -P)"
		else
			common_git="$(cd "$wt_gitdir/$commondir_rel" && pwd -P)"
		fi
	else
		common_git="$wt_gitdir"
	fi
else
	die 'operator checkout must have a .git directory or worktree pointer'
fi

if [[ "${common_git##*/}" == ".git" ]]; then
	add_repo_root "${common_git%/.git}"
fi
if [[ -d "$common_git/worktrees" ]]; then
	for wt_ptr in "$common_git"/worktrees/*/gitdir; do
		[[ -f "$wt_ptr" && ! -L "$wt_ptr" ]] || continue
		IFS= read -r wt_dotgit <"$wt_ptr" || continue
		wt_dotgit="${wt_dotgit%$'\r'}"
		[[ "$wt_dotgit" == /* ]] || wt_dotgit="${wt_ptr%/*}/$wt_dotgit"
		add_repo_root "${wt_dotgit%/.git}"
	done
fi

outside_roots() {
	local cand="$1" rroot
	for rroot in "${repo_roots[@]}"; do
		case "$cand" in
		"$rroot" | "$rroot"/*) return 1 ;;
		esac
	done
	return 0
}

not_samefile_in_roots() {
	local hit
	hit="$("$find_bin" "${repo_roots[@]}" -xdev -samefile "$1" -print -quit)" || return 1
	[[ -z "$hit" ]]
}

prelim_dirs=()
IFS=: read -r -a path_entries <<<"${PATH:-}"
for entry in ${path_entries[@]+"${path_entries[@]}"}; do
	[[ "$entry" == /* && -d "$entry" ]] || continue
	resolved="$(cd "$entry" && pwd -P)"
	[[ "$resolved" != *[:$'\n'$'\r']* ]] || continue
	outside_roots "$resolved" || continue
	prelim_dirs+=("$resolved")
done
[[ ${#prelim_dirs[@]} -gt 0 ]] || die 'no absolute PATH entry'
PATH="/usr/bin:/bin"
export PATH

# Parse workspace rust-version and validate RUSTUP_HOME using bash builtins
# before invoking Python so Python can validate the MSRV toolchain binaries too.
msrv=""
while IFS= read -r cargo_line; do
	cargo_line="${cargo_line%$'\r'}"
	if [[ "$cargo_line" =~ ^rust-version[[:space:]]*=[[:space:]]*\"([0-9]+\.[0-9]+\.[0-9]+)\"[[:space:]]*$ ]]; then
		msrv="${BASH_REMATCH[1]}"
		break
	fi
done <"$root/Cargo.toml"
[[ -n "$msrv" ]] || die 'workspace rust-version is required'

raw_rustup="${RUSTUP_HOME:-${HOME:-}/.rustup}"
[[ "$raw_rustup" == /* && -d "$raw_rustup" && ! -L "${raw_rustup%/}" ]] ||
	die 'RUSTUP_HOME must be an existing non-symlink absolute directory'
rustup_home="$(cd "$raw_rustup" && pwd -P)"
[[ "$rustup_home" != *[:$'\n'$'\r']* ]] || die 'RUSTUP_HOME may not contain path delimiter characters'
outside_roots "$rustup_home" || die 'RUSTUP_HOME must be outside the repository and its worktrees'
not_samefile_in_roots "$rustup_home" || die 'RUSTUP_HOME must be outside the repository and its worktrees'

# Resolve and validate Python 3.11+ before ever executing it (checking symlink
# targets and device/inode identity against every repo/worktree root, including
# case-insensitive or hardlinked aliases).
python_bin=""
if [[ -n "$requested_python" ]]; then
	if [[ "$requested_python" == /* ]]; then
		python_bin="$(resolve_exe "$requested_python")" || die 'PYTHON must name an executable file'
		[[ "$python_bin" != *[:$'\n'$'\r']* ]] || die 'PYTHON may not contain path delimiter characters'
		py_parent="$(cd "${requested_python%/*}" 2>/dev/null && pwd -P)" || die 'PYTHON parent directory not found'
		outside_roots "$py_parent" || die 'PYTHON must resolve outside the repository'
		outside_roots "$python_bin" || die 'PYTHON must resolve outside the repository'
		not_samefile_in_roots "$py_parent" || die 'PYTHON must resolve outside the repository'
		not_samefile_in_roots "$python_bin" || die 'PYTHON must resolve outside the repository'
	elif [[ "$requested_python" != */* ]]; then
		for entry in "${prelim_dirs[@]}"; do
			if [[ -x "$entry/$requested_python" ]] &&
				resolved_py="$(resolve_exe "$entry/$requested_python")" &&
				[[ "$resolved_py" != *[:$'\n'$'\r']* ]] &&
				outside_roots "$resolved_py" &&
				not_samefile_in_roots "$resolved_py"; then
				python_bin="$resolved_py"
				break
			fi
		done
		[[ -n "$python_bin" ]] || die "$requested_python not found on the trusted PATH"
	else
		die 'PYTHON may not be a relative path'
	fi
else
	fallback_py=""
	for cand_name in python3.14 python3.13 python3.12 python3; do
		for entry in "${prelim_dirs[@]}"; do
			if [[ -x "$entry/$cand_name" ]] &&
				resolved_py="$(resolve_exe "$entry/$cand_name")" &&
				[[ "$resolved_py" != *[:$'\n'$'\r']* ]] &&
				outside_roots "$resolved_py" &&
				not_samefile_in_roots "$resolved_py"; then
				[[ -n "$fallback_py" ]] || fallback_py="$resolved_py"
				if "$resolved_py" -I -B -c 'import sys, yaml; assert sys.version_info >= (3, 11)' >/dev/null 2>&1; then
					python_bin="$resolved_py"
					break 2
				fi
			fi
		done
	done
	[[ -n "$python_bin" ]] || python_bin="$fallback_py"
	[[ -n "$python_bin" ]] || die 'python3 not found on the trusted PATH'
fi

# Verify Python 3.11+, check filesystem-identity containment across PATH and
# the MSRV toolchain under RUSTUP_HOME, and return clean PATH + toolchain bin.
py_boot="$("$python_bin" -I -B - "$msrv" "$rustup_home" "${#repo_roots[@]}" "${repo_roots[@]}" "${prelim_dirs[@]}" <<'PYPATH'
import errno
import os
import shutil
import stat
import sys

if sys.version_info < (3, 11):
    raise SystemExit("error: Python 3.11 or newer is required")

BAD_PATH_CHARS = (":", "\n", "\r", "\x00")


def has_bad_chars(value: str) -> bool:
    return any(ch in value for ch in BAD_PATH_CHARS)


msrv = sys.argv[1]
rustup_home = os.path.realpath(sys.argv[2])
n_roots = int(sys.argv[3])
roots = [os.path.realpath(r) for r in sys.argv[4 : 4 + n_roots]]
dirs = sys.argv[4 + n_roots :]


def walk_fail(err: OSError) -> None:
    raise SystemExit(f"error: cannot traverse directory during containment check: {err}")


root_ids: set[tuple[int, int]] = set()
repo_inodes: set[tuple[int, int]] = set()
for r in roots:
    try:
        rst = os.stat(r)
    except OSError as err:
        raise SystemExit(f"error: cannot stat repository root: {err}")
    root_ids.add((rst.st_dev, rst.st_ino))
    for cur, subdirs, files in os.walk(r, followlinks=False, onerror=walk_fail):
        for name in files:
            p = os.path.join(cur, name)
            try:
                st = os.lstat(p)
            except OSError as err:
                raise SystemExit(f"error: cannot stat repository entry: {err}")
            if not stat.S_ISLNK(st.st_mode) and st.st_nlink > 1:
                repo_inodes.add((st.st_dev, st.st_ino))

stat_id_cache: dict[str, tuple[int, int] | None] = {}


def cached_stat_id(path: str) -> tuple[int, int] | None:
    if path in stat_id_cache:
        return stat_id_cache[path]
    try:
        st = os.stat(path)
        ident: tuple[int, int] | None = (st.st_dev, st.st_ino)
    except OSError:
        ident = None
    stat_id_cache[path] = ident
    return ident


def inside_roots(path: str) -> bool:
    # Check both string prefixes and filesystem device/inode ancestry so
    # case-insensitive or Unicode-normalized spellings on macOS cannot bypass.
    real = os.path.realpath(path)
    if any(real == r or real.startswith(r + os.sep) for r in roots):
        return True
    for spelled in (os.path.abspath(path), real):
        cur = spelled
        while True:
            ident = cached_stat_id(cur)
            if ident is not None and ident in root_ids:
                return True
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent
    return False


def tainted(path: str) -> bool:
    if inside_roots(path):
        return True
    try:
        st = os.stat(path)
    except OSError:
        return True
    ident = (st.st_dev, st.st_ino)
    return ident in root_ids or ident in repo_inodes


def dir_entry_tainted(entry: os.DirEntry[str]) -> bool:
    if inside_roots(entry.path):
        return True
    if entry.is_symlink() or repo_inodes:
        try:
            st = os.stat(entry.path)
        except OSError as err:
            if err.errno == errno.ENOENT and entry.is_symlink():
                return False
            return True
        ident = (st.st_dev, st.st_ino)
        if ident in root_ids or ident in repo_inodes:
            return True
    return False


if has_bad_chars(os.path.realpath(sys.executable)) or tainted(sys.executable):
    raise SystemExit("error: PYTHON realpath must be outside the repository")
if has_bad_chars(rustup_home) or inside_roots(rustup_home):
    raise SystemExit("error: RUSTUP_HOME must be outside the repository")

tc_root = os.path.join(rustup_home, "toolchains")
if not os.path.isdir(tc_root) or os.path.islink(tc_root) or inside_roots(tc_root):
    raise SystemExit("error: RUSTUP_HOME/toolchains directory is missing or untrusted")
arch = os.uname().machine
candidates: list[str] = []
with os.scandir(tc_root) as it:
    for entry in it:
        if entry.name == msrv or entry.name.startswith(msrv + "-"):
            candidates.append(entry.path)
if not candidates:
    raise SystemExit(f"error: MSRV toolchain {msrv} is not installed under RUSTUP_HOME")
candidates.sort(key=lambda p: (0 if arch in os.path.basename(p) else 1, os.path.basename(p)))
tc_dir = os.path.realpath(candidates[0])
if has_bad_chars(tc_dir) or tainted(tc_dir):
    raise SystemExit("error: MSRV toolchain resolves inside the repository")


def scan_tc_tree(directory: str, stack_ids: frozenset[tuple[int, int]], visited_ids: set[tuple[int, int]]) -> None:
    if inside_roots(directory):
        raise SystemExit("error: MSRV toolchain directory resolves inside the repository")
    try:
        dst = os.stat(directory)
    except OSError as err:
        raise SystemExit(f"error: cannot stat MSRV toolchain directory: {err}")
    did = (dst.st_dev, dst.st_ino)
    if did in root_ids or did in repo_inodes:
        raise SystemExit("error: MSRV toolchain directory aliases a repository path")
    if did in stack_ids:
        raise SystemExit("error: symlink cycle in MSRV toolchain directory")
    if did in visited_ids:
        return
    visited_ids.add(did)
    try:
        with os.scandir(directory) as it:
            for entry in it:
                ep = entry.path
                if inside_roots(ep):
                    raise SystemExit(f"error: MSRV toolchain entry {entry.name} resolves inside the repository")
                try:
                    est = os.stat(ep)
                except OSError as err:
                    if err.errno == errno.ENOENT and entry.is_symlink():
                        continue
                    raise SystemExit(f"error: cannot stat MSRV toolchain entry {entry.name}: {err}")
                eident = (est.st_dev, est.st_ino)
                if eident in root_ids or eident in repo_inodes:
                    raise SystemExit(f"error: MSRV toolchain entry {entry.name} aliases a repository path")
                if stat.S_ISDIR(est.st_mode):
                    scan_tc_tree(os.path.realpath(ep), stack_ids | {did}, visited_ids)
    except OSError as err:
        raise SystemExit(f"error: cannot scan MSRV toolchain directory: {err}")


scan_tc_tree(tc_dir, frozenset(), set())
tc_bin = os.path.realpath(os.path.join(tc_dir, "bin"))
if has_bad_chars(tc_bin) or not os.path.isdir(tc_bin) or inside_roots(tc_bin):
    raise SystemExit("error: MSRV toolchain bin directory is invalid")
for req_bin in ("cargo", "rustc"):
    bp = os.path.join(tc_bin, req_bin)
    if not (os.path.isfile(bp) and os.access(bp, os.X_OK)) or tainted(bp):
        raise SystemExit(f"error: MSRV {req_bin} binary is missing or untrusted")

clean_dirs: list[str] = []
for d in dirs:
    rd = os.path.realpath(d)
    if has_bad_chars(d) or has_bad_chars(rd) or inside_roots(d) or inside_roots(rd):
        continue
    poisoned_dir = False
    try:
        with os.scandir(rd) as it:
            for entry in it:
                if dir_entry_tainted(entry):
                    poisoned_dir = True
                    break
    except OSError:
        continue
    if not poisoned_dir and rd not in clean_dirs:
        clean_dirs.append(rd)

if not clean_dirs:
    raise SystemExit("error: no trusted PATH directory available")

clean_path = ":".join(clean_dirs)
for tool in ("bash", "sh", "awk", "cargo", "rustc", "curl", "git", "jq", "sed", "tr", "grep", "head", "mkdir", "cmp", "mktemp", "rm", "chmod", "sleep", "seq", "env", "dirname", "basename", "uname", "cat", "cut", "sort", "find"):
    found = shutil.which(tool, path=clean_path)
    if not found or has_bad_chars(found) or tainted(found):
        raise SystemExit(f"error: {tool} not found on the trusted PATH")
for opt_tool in ("gh", "python3", "decernor"):
    found_opt = shutil.which(opt_tool, path=clean_path)
    if found_opt and (has_bad_chars(found_opt) or tainted(found_opt)):
        raise SystemExit(f"error: {opt_tool} resolves inside the repository")

print(clean_path)
print(tc_bin)
PYPATH
)" || die 'failed to establish trusted PATH and MSRV toolchain'
{
	IFS= read -r trusted_path || trusted_path=""
	IFS= read -r toolchain_bin || toolchain_bin=""
	if IFS= read -r _; then
		die 'unexpected output while establishing trusted toolchain paths'
	fi
} <<<"$py_boot"
[[ -n "$trusted_path" && -n "$toolchain_bin" && "$toolchain_bin" != *:* ]] ||
	die 'failed to parse trusted toolchain paths'
PATH="$trusted_path"
export PATH
export PYTHON="$python_bin"

# shellcheck source=scripts/release-assets.sh
source "$root/scripts/release-assets.sh"
# shellcheck source=scripts/release-gh.sh
source "$root/scripts/release-gh.sh"

publish=0
verify_only=0
index_url="https://github.com/rust-lang/crates.io-index"
crates_io_index="$index_url"
registry_name=crates-io
download="https://static.crates.io/crates"
has_index=0
has_dl=0
while [[ $# -gt 0 ]]; do
	case "$1" in
	--publish) publish=1 ;;
	--verify-published) verify_only=1 ;;
	--registry-index)
		[[ $# -ge 2 ]] || die 'missing value for --registry-index'
		index_url="$2"
		registry_name=testreg
		has_index=1
		shift
		;;
	--registry-dl)
		[[ $# -ge 2 ]] || die 'missing value for --registry-dl'
		download="$2"
		has_dl=1
		shift
		;;
	--)
		shift
		break
		;;
	-*)
		die "unknown option $1"
		;;
	*)
		break
		;;
	esac
	shift
done
[[ $((publish + verify_only)) -le 1 ]] || die '--publish and --verify-published are mutually exclusive'
[[ $# -eq 1 && -n "${1:-}" ]] || die 'usage: release-crate-publish.sh [--publish | --verify-published] CRATE'
crate="$1"
[[ "$publish" == 0 || -z "${CI:-}" ]] || die 'crates.io publication is a local maintainer step, never CI'

if [[ "$has_index" != 0 || "$has_dl" != 0 ]]; then
	[[ "$has_index" == 1 && "$has_dl" == 1 ]] || die 'test registry requires both --registry-index and --registry-dl'
	"$python_bin" -I -B - "$index_url" "$download" <<'PYURL'
import sys
from urllib.parse import urlsplit
for raw in sys.argv[1:]:
    url = urlsplit(raw.removeprefix("sparse+"))
    if (url.scheme != "http" or url.hostname not in ("127.0.0.1", "::1")
            or url.username is not None or url.password is not None
            or url.query or url.fragment or not url.port):
        raise SystemExit("error: test registry endpoints must be loopback HTTP with explicit ports")
PYURL
fi

grep -Fxq -- "$crate" "$root/config/release/publishable-crates.txt" || die 'one published crate required'
[[ -z "${CARGO_REGISTRY_TOKEN+x}${CARGO_REGISTRIES_CRATES_IO_TOKEN+x}" ]] ||
	die 'unset CARGO_REGISTRY_TOKEN: the token reaches Cargo only through the release provider'
[[ -z "$(git status --porcelain --untracked-files=all)" ]] || die 'clean trusted operator checkout required'
[[ -z "$(git ls-files -v | grep -v '^H ' || true)" ]] || die 'index entries hide working-tree changes'

# Validate optional RECORDPRIMS_DECERNOR_BIN before invoking tag verification.
if [[ -n "${RECORDPRIMS_DECERNOR_BIN:-}" ]]; then
	[[ "$RECORDPRIMS_DECERNOR_BIN" == /* ]] || die 'RECORDPRIMS_DECERNOR_BIN must be an absolute path'
	resolved_decernor="$(resolve_exe "$RECORDPRIMS_DECERNOR_BIN")" || die 'RECORDPRIMS_DECERNOR_BIN must name an executable file'
	decernor_parent="$(cd "${RECORDPRIMS_DECERNOR_BIN%/*}" 2>/dev/null && pwd -P)" || die 'RECORDPRIMS_DECERNOR_BIN parent directory not found'
	outside_roots "$decernor_parent" || die 'RECORDPRIMS_DECERNOR_BIN must resolve outside the repository'
	outside_roots "$resolved_decernor" || die 'RECORDPRIMS_DECERNOR_BIN must resolve outside the repository'
	not_samefile_in_roots "$decernor_parent" || die 'RECORDPRIMS_DECERNOR_BIN must resolve outside the repository'
	not_samefile_in_roots "$resolved_decernor" || die 'RECORDPRIMS_DECERNOR_BIN must resolve outside the repository'
	export RECORDPRIMS_DECERNOR_BIN="$resolved_decernor"
fi

# 1. Bind.
release_anchor
commit="$anchor_commit"
tag="$anchor_tag"
RUSTUP_HOME="$rustup_home" "$python_bin" -I -B "$root/scripts/check-registry-config.py"
RECORDPRIMS_EXPECTED_TAG_OBJECT="$anchor_object" \
	RECORDPRIMS_EXPECTED_COMMIT="$anchor_commit" \
	"$root/scripts/release-verify-published-tag.sh" >/dev/null

records="${RECORDPRIMS_CRATE_RECORDS:-$root/dist/crates}"
[[ "$records" == /* && -d "$records" && ! -L "${records%/}" ]] ||
	die 'RECORDPRIMS_CRATE_RECORDS must name the fetched verification records'

scratch_parent="${TMPDIR:-${XDG_RUNTIME_DIR:-/tmp}}"
[[ "$scratch_parent" == /* && -d "$scratch_parent" && ! -L "${scratch_parent%/}" ]] ||
	die 'TMPDIR must be an existing non-symlink absolute directory'
scratch_parent_real="$(cd "$scratch_parent" && pwd -P)"
if [[ "$scratch_parent" =~ [[:space:]\'\"\\:\;] ]] || [[ "$scratch_parent_real" =~ [[:space:]\'\"\\:\;] ]]; then
	die 'TMPDIR may not contain whitespace, quotes, backslashes, or delimiter characters'
fi
"$python_bin" -I -B - "$scratch_parent" "${repo_roots[@]}" <<'PYSCRATCH' || die 'TMPDIR must be outside the repository and its worktrees'
import os, sys
target = sys.argv[1]
root_ids = {(s.st_dev, s.st_ino) for r in sys.argv[2:] for s in [os.stat(r)]}
for spelled in (os.path.abspath(target), os.path.realpath(target)):
    cur = spelled
    while True:
        try:
            st = os.stat(cur)
            if (st.st_dev, st.st_ino) in root_ids:
                sys.exit(1)
        except OSError:
            pass
        nxt = os.path.dirname(cur)
        if nxt == cur:
            break
        cur = nxt
PYSCRATCH
scratch="$(cd "$(mktemp -d "${scratch_parent_real%/}/recordprims-publish.XXXXXX")" && pwd -P)"
source_tree="$scratch/source"
cleanup() {
	git -C "$root" worktree remove --force "$source_tree" >/dev/null 2>&1 || true
	rm -rf "$scratch"
}
trap cleanup EXIT

if [[ "$publish" == 1 && "$index_url" == "$crates_io_index" ]]; then
	# Refuse world-writable ancestors above scratch (e.g. /tmp on multi-user
	# Linux) so another local user cannot plant an ancestor .cargo/config.toml.
	"$python_bin" -I -B - "$scratch" <<'PYTMP' || die 'TMPDIR has a world-writable ancestor; set TMPDIR to a private 0700 directory for live publication'
import os, pathlib, stat, sys
p = pathlib.Path(sys.argv[1]).resolve()
for anc in [p, *p.parents]:
    if str(anc) == "/":
        continue
    if stat.S_IMODE(os.lstat(anc).st_mode) & 0o002:
        sys.exit(1)
PYTMP
	command -v gh >/dev/null || die 'gh not found on the trusted PATH'
	"$root/scripts/release-github-preflight.sh" >/dev/null
	rel_json="$(release_gh api "repos/$assets_repo/releases/tags/$tag" 2>/dev/null || true)"
	if [[ -z "$rel_json" ]] || ! jq -e --arg tag "$tag" --arg commit "$commit" \
		'.tag_name == $tag and .target_commitish == $commit and .draft == false and .prerelease == false and .immutable == true' \
		<<<"$rel_json" >/dev/null; then
		die 'publish the immutable GitHub release before publishing crates'
	fi
fi

"$python_bin" -I -B "$root/scripts/release-source-check.py" "$commit" --repo "$root"
git -C "$root" -c core.hooksPath=/dev/null worktree add --quiet --detach "$source_tree" "$commit"
"$python_bin" -I -B "$root/scripts/release-source-check.py" "$commit" --repo "$root" --worktree "$source_tree"
RUSTUP_HOME="$rustup_home" "$python_bin" -I -B "$root/scripts/check-registry-config.py" --source-root "$source_tree"
mkdir -p "$scratch/meta"
PATH="$toolchain_bin:$PATH" RUSTUP_HOME="$rustup_home" RECORDPRIMS_RELEASE_TOOLCHAIN="$msrv" RECORDPRIMS_RELEASE_CARGO_ISOLATED="$scratch/meta" \
	"$python_bin" -I -B "$root/scripts/release-crates.py" --source-root "$source_tree" check >/dev/null

version="$(tr -d '\r\n' <"$source_tree/VERSION")"
[[ "$tag" == "v$version" ]] || die 'verified source version differs from the ceremony tag'
tagged_msrv="$(sed -n 's/^rust-version = "\(.*\)"/\1/p' "$source_tree/Cargo.toml" | head -n 1)"
[[ "$tagged_msrv" == "$msrv" ]] || die 'tagged workspace rust-version differs from trusted checkout'
[[ -f "$source_tree/.github/workflows/release.yml" && ! -L "$source_tree/.github/workflows/release.yml" ]] ||
	die 'tagged release commit has no .github/workflows/release.yml'
workflow_sha256="$(release_hash sha256 "$source_tree/.github/workflows/release.yml")"

verified="$("$python_bin" -I -B "$root/scripts/release-crate-record.py" check "$records/$crate.identity.json" "$records/$crate-$version.crate" \
	--tag "$tag" --object "$anchor_object" --commit "$commit" --workflow-sha256 "$workflow_sha256" \
	--crate "$crate" --version "$version" --registry "$registry_name")" ||
	die "the CI verification record for $crate does not match this release"

if [[ "$index_url" == "$crates_io_index" ]]; then
	art_meta="$("$python_bin" -I -B "$root/scripts/release-crate-record.py" check-artifact \
		"$records/$crate.artifact.json" "$records/$crate.identity.json" "$records/$crate-$version.crate" \
		--tag "$tag" --object "$anchor_object" --commit "$commit" --workflow-sha256 "$workflow_sha256" \
		--crate "$crate" --version "$version")" ||
		die "local verification files for $crate have no matching CI artifact binding"
	recorded_art_id="${art_meta%% *}"
	recorded_art_sha256="${art_meta#* }"
fi

if [[ "$publish" == 1 && "$index_url" == "$crates_io_index" ]]; then
	rec_run="$(jq -r .run_id "$records/$crate.identity.json")"
	rec_attempt="$(jq -r .run_attempt "$records/$crate.identity.json")"
	run_json="$(release_gh api "repos/$assets_repo/actions/runs/$rec_run" 2>/dev/null || true)"
	if [[ -z "$run_json" ]] || ! jq -e --arg commit "$commit" --arg tag "$tag" --arg attempt "$rec_attempt" \
		'.status == "completed" and .conclusion == "success" and .event == "push" and .head_sha == $commit and .head_branch == $tag and .path == ".github/workflows/release.yml" and (.run_attempt | tostring) == $attempt' \
		<<<"$run_json" >/dev/null; then
		die 'the CI verification run is not a current successful release.yml run for this tag and commit'
	fi
	arts_json="$(release_gh api "repos/$assets_repo/actions/runs/$rec_run/artifacts?per_page=100" 2>/dev/null || true)"
	if [[ -z "$arts_json" ]] || ! jq -e --arg name "crate-$crate" --argjson aid "$recorded_art_id" --arg adig "sha256:$recorded_art_sha256" --argjson run "$rec_run" --arg commit "$commit" \
		'[.artifacts // [] | .[] | select(.name == $name and .expired == false)] | length == 1 and .[0].id == $aid and .[0].digest == $adig and .[0].workflow_run.id == $run and .[0].workflow_run.head_sha == $commit' \
		<<<"$arts_json" >/dev/null; then
		die 'local verification files have no matching CI artifact on the release.yml run'
	fi
	release_gh api "repos/$assets_repo/actions/artifacts/$recorded_art_id/zip" >"$scratch/live-artifact.zip" 2>/dev/null ||
		die "could not download CI verification artifact $recorded_art_id"
	live_attempt="$(release_gh api "repos/$assets_repo/actions/runs/$rec_run" --jq .run_attempt 2>/dev/null || true)"
	[[ "$live_attempt" == "$rec_attempt" ]] || die 'CI verification run attempt changed during artifact check'
	"$python_bin" -I -B "$root/scripts/release-crate-record.py" unpack-artifact \
		"$scratch/live-artifact.zip" "$scratch/live-artifact" "$crate" "$version" \
		--expected-zip-sha256 "$recorded_art_sha256" ||
		die 'downloaded CI verification artifact failed validation'
	cmp -s "$scratch/live-artifact/$crate.identity.json" "$records/$crate.identity.json" ||
		die 'local verification record differs from the live CI artifact'
	cmp -s "$scratch/live-artifact/$crate-$version.crate" "$records/$crate-$version.crate" ||
		die 'local crate archive differs from the live CI artifact'
fi

validate_external_target_path() {
	local target_file="$1" label="$2" parent_dir
	[[ "$target_file" == /* && ! -L "$target_file" ]] || die "$label must be a non-symlink absolute path"
	parent_dir="${target_file%/*}"
	[[ -n "$parent_dir" && -d "$parent_dir" && ! -L "$parent_dir" ]] || die "$label parent directory must exist"
	"$python_bin" -I -B - "$target_file" "$parent_dir" "${repo_roots[@]}" "$source_tree" <<'PYEXT' || die "$label must be outside the repository and its worktrees"
import os, stat, sys
target_file, parent_dir = sys.argv[1], sys.argv[2]
roots = sys.argv[3:]
root_ids = {(s.st_dev, s.st_ino) for r in roots for s in [os.stat(r)]}
for spelled in (os.path.abspath(parent_dir), os.path.realpath(parent_dir)):
    cur = spelled
    while True:
        try:
            st = os.stat(cur)
            if (st.st_dev, st.st_ino) in root_ids:
                sys.exit(1)
        except OSError:
            pass
        nxt = os.path.dirname(cur)
        if nxt == cur:
            break
        cur = nxt
if os.path.exists(target_file):
    lst = os.stat(target_file)
    if lst.st_nlink > 1:
        for r in roots:
            for dp, _, fns in os.walk(r, followlinks=False):
                for fn in fns:
                    try:
                        ost = os.lstat(os.path.join(dp, fn))
                    except OSError:
                        continue
                    if not stat.S_ISLNK(ost.st_mode) and (ost.st_dev, ost.st_ino) == (lst.st_dev, lst.st_ino):
                        sys.exit(1)
PYEXT
}

if [[ -n "$outcome_file_override" ]]; then
	validate_external_target_path "$outcome_file_override" "RECORDPRIMS_CRATE_OUTCOME_FILE"
	outcome_file="$outcome_file_override"
else
	[[ ! -L "$root/dist" ]] || die 'unsafe dist symlink'
	outcomes_dir="$root/dist/crate-outcomes"
	[[ ! -L "$outcomes_dir" ]] || die 'unsafe dist/crate-outcomes symlink'
	mkdir -p "$outcomes_dir"
	outcome_file="$outcomes_dir/$registry_name-$crate-$version.outcome.json"
	[[ ! -L "$outcome_file" ]] || die 'unsafe outcome state file symlink'
fi

validate_existing_outcome() {
	"$python_bin" -I -B - "$outcome_file" "$registry_name" "$index_url" "$crate" "$version" "$tag" "$anchor_object" "$commit" "$verified" <<'PYVAL' || die "outcome journal $outcome_file does not match this release identity or approved digest; inspect before continuing"
import json
import os
import sys

out_path, reg_name, idx_url, crate, version, tag, obj, commit, approved_sha = sys.argv[1:]
if os.path.islink(out_path) or not os.path.isfile(out_path):
    sys.exit(1)
with open(out_path, encoding="utf-8") as handle:
    data = json.load(handle)
expected_keys = {
    "format",
    "registry",
    "index_url",
    "crate",
    "version",
    "tag",
    "object",
    "commit",
    "approved_sha256",
    "status",
    "reason",
    "detail",
    "cargo_exit_code",
    "token_released",
}
if not isinstance(data, dict) or set(data) != expected_keys:
    sys.exit(1)
if (
    data["format"] != "recordprims-crate-publish-outcome/v0"
    or data["registry"] != reg_name
    or data["index_url"] != idx_url
    or data["crate"] != crate
    or data["version"] != version
    or data["tag"] != tag
    or data["object"] != obj
    or data["commit"] != commit
    or data["approved_sha256"] != approved_sha
    or data["status"] not in ("not-published", "outcome-unknown", "published-but-verification-failed", "complete")
    or not isinstance(data["reason"], str)
    or not data["reason"]
    or not isinstance(data["detail"], str)
    or not isinstance(data["cargo_exit_code"], int)
    or isinstance(data["cargo_exit_code"], bool)
    or not isinstance(data["token_released"], bool)
):
    sys.exit(1)
print(data["status"])
print(data["reason"])
print(data["cargo_exit_code"])
print("true" if data["token_released"] else "false")
PYVAL
}

write_outcome() {
	local status="$1" reason="$2" cargo_rc="$3" tok_rel="$4" detail="${5:-}"
	"$python_bin" -I -B - "$outcome_file" "$registry_name" "$index_url" "$crate" "$version" "$tag" "$anchor_object" "$commit" "$verified" "$status" "$reason" "$detail" "$cargo_rc" "$tok_rel" <<'PYOUT'
import json
import os
import sys

out_path, reg_name, idx_url, crate, version, tag, obj, commit, approved_sha, status, reason, detail, cargo_rc, tok_rel = sys.argv[1:]
parent_dir = os.path.dirname(out_path)
tmp_path = f"{out_path}.tmp.{os.getpid()}"
payload = {
    "format": "recordprims-crate-publish-outcome/v0",
    "registry": reg_name,
    "index_url": idx_url,
    "crate": crate,
    "version": version,
    "tag": tag,
    "object": obj,
    "commit": commit,
    "approved_sha256": approved_sha,
    "status": status,
    "reason": reason,
    "detail": detail,
    "cargo_exit_code": int(cargo_rc),
    "token_released": tok_rel == "true",
}
data = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
fd = os.open(tmp_path, flags, 0o600)
try:
    written = 0
    while written < len(data):
        written += os.write(fd, data[written:])
    os.fsync(fd)
finally:
    os.close(fd)
os.replace(tmp_path, out_path)
dir_fd = os.open(parent_dir, os.O_RDONLY)
try:
    os.fsync(dir_fd)
finally:
    os.close(dir_fd)
PYOUT
}

claim_publish_attempt() {
	"$python_bin" -I -B - "$outcome_file" "$registry_name" "$index_url" "$crate" "$version" "$tag" "$anchor_object" "$commit" "$verified" <<'PYCLAIM' || die "could not exclusively claim publication attempt in $outcome_file; inspect existing state or run --verify-published"
import errno
import json
import os
import stat
import sys

out_path, reg_name, idx_url, crate, version, tag, obj, commit, approved_sha = sys.argv[1:]
parent_dir = os.path.dirname(out_path)
lock_path = f"{out_path}.lock"
payload = {
    "format": "recordprims-crate-publish-outcome/v0",
    "registry": reg_name,
    "index_url": idx_url,
    "crate": crate,
    "version": version,
    "tag": tag,
    "object": obj,
    "commit": commit,
    "approved_sha256": approved_sha,
    "status": "outcome-unknown",
    "reason": "upload-in-progress",
    "detail": "attempt claimed before launching Cargo",
    "cargo_exit_code": -1,
    "token_released": False,
}
data = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
nofollow = getattr(os, "O_NOFOLLOW", 0)


def sync_dir(path):
    dfd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def write_all(fd, buf):
    off = 0
    while off < len(buf):
        off += os.write(fd, buf[off:])
    os.fsync(fd)


lock_fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o600)
try:
    try:
        fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o600)
    except OSError as err:
        if err.errno != errno.EEXIST:
            raise
        efd = os.open(out_path, os.O_RDONLY | nofollow)
        try:
            st = os.fstat(efd)
            if not stat.S_ISREG(st.st_mode):
                sys.exit(1)
            with os.fdopen(efd, "r", encoding="utf-8") as handle:
                efd = -1
                existing = json.load(handle)
        finally:
            if efd >= 0:
                os.close(efd)
        if (
            not isinstance(existing, dict)
            or existing.get("format") != "recordprims-crate-publish-outcome/v0"
            or existing.get("registry") != reg_name
            or existing.get("index_url") != idx_url
            or existing.get("crate") != crate
            or existing.get("version") != version
            or existing.get("tag") != tag
            or existing.get("object") != obj
            or existing.get("commit") != commit
            or existing.get("approved_sha256") != approved_sha
            or existing.get("status") != "not-published"
        ):
            sys.exit(1)
        tmp_path = f"{out_path}.claim.{os.getpid()}"
        tfd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o600)
        try:
            write_all(tfd, data)
        finally:
            os.close(tfd)
        os.replace(tmp_path, out_path)
        sync_dir(parent_dir)
    else:
        try:
            write_all(fd, data)
        finally:
            os.close(fd)
        sync_dir(parent_dir)
finally:
    os.close(lock_fd)
    try:
        os.unlink(lock_path)
    except OSError:
        pass
PYCLAIM
}

fresh_home() {
	mktemp -d "$scratch/cargo-home.XXXXXX"
}
registry_args=()
index_flags=()
curl_proto=(--proto '=https' --proto-redir '=https' --tlsv1.2)
user_agent='recordprims-release-verify/1.0 (+https://github.com/3leaps/recordprims)'
if [[ "$index_url" != "$crates_io_index" ]]; then
	registry_args=(--registry testreg)
	index_flags=(--allow-http)
	registry_config() { printf '[registries.testreg]\nindex = "%s"\n' "$index_url"; }
	sparse_index="$index_url"
	curl_proto=(--proto '=http' --proto-redir '=http')
else
	registry_config() { :; }
	sparse_index="https://index.crates.io/"
fi

index_cksum() {
	"$python_bin" -I -B "$root/scripts/release-index-entry.py" ${index_flags[@]+"${index_flags[@]}"} "$sparse_index" "$1" "$version"
}
indexed() {
	local rc=0
	index_cksum "$1" >/dev/null 2>&1 || rc=$?
	[[ "$rc" != 3 ]] || die "$1@$version is yanked on the index"
	[[ "$rc" -le 1 ]] || die "could not read the index entry for $1"
	return "$rc"
}

verify_registry_publication() {
	local write_state="$1" cargo_rc="$2" tok_rel="$3" rc=0 got_cksum="" dl_err=""
	got_cksum="$(index_cksum "$crate" 2>/dev/null)" || rc=$?
	if [[ "$rc" == 3 ]]; then
		[[ "$write_state" == 0 ]] || write_outcome "published-but-verification-failed" "yanked-on-index" "$cargo_rc" "$tok_rel" "crate version is yanked on index"
		die "$crate@$version is yanked on the index (status: published-but-verification-failed)"
	fi
	if [[ "$rc" == 2 ]]; then
		[[ "$write_state" == 0 ]] || write_outcome "outcome-unknown" "index-query-failed" "$cargo_rc" "$tok_rel" "sparse index query failed"
		die "could not read the index entry for $crate (status: outcome-unknown)"
	fi
	if [[ "$rc" == 1 ]]; then
		return 1
	fi
	if [[ "$got_cksum" != "$verified" ]]; then
		[[ "$write_state" == 0 ]] || write_outcome "published-but-verification-failed" "index-checksum-mismatch" "$cargo_rc" "$tok_rel" "index cksum $got_cksum != $verified"
		die "the index checksum for $crate differs from the verified archive (status: published-but-verification-failed)"
	fi
	if ! curl --disable "${curl_proto[@]}" --fail --silent --show-error --location --retry 3 \
		-A "$user_agent" \
		--output "$scratch/published.crate" \
		"$download/$crate/$crate-$version.crate" 2>"$scratch/curl.err"; then
		dl_err="$(tr '\r\n' '  ' <"$scratch/curl.err" | cut -c1-240)"
		[[ -n "$dl_err" ]] || dl_err="archive download failed"
		[[ "$write_state" == 0 ]] || write_outcome "published-but-verification-failed" "download-failed" "$cargo_rc" "$tok_rel" "$dl_err"
		die "could not download the published $crate archive ($dl_err) (status: published-but-verification-failed; retry read-only verification with --verify-published)"
	fi
	if [[ "$(release_hash sha256 "$scratch/published.crate")" != "$verified" ]] ||
		! "$python_bin" -I -B "$root/scripts/release-crates.py" vcs-info "$scratch/published.crate" "$crate" "$version" "$commit" "crates/$crate" >/dev/null 2>&1; then
		[[ "$write_state" == 0 ]] || write_outcome "published-but-verification-failed" "downloaded-archive-mismatch" "$cargo_rc" "$tok_rel" "downloaded archive digest or vcs-info differs"
		die "the published $crate archive differs from the verified one (status: published-but-verification-failed)"
	fi
	return 0
}

if [[ "$verify_only" == 1 ]]; then
	prior_status="none"
	prior_reason=""
	prior_rc=0
	prior_rel="false"
	if [[ -e "$outcome_file" || -L "$outcome_file" ]]; then
		prior_info="$(validate_existing_outcome)"
		{
			IFS= read -r prior_status
			IFS= read -r prior_reason
			IFS= read -r prior_rc
			IFS= read -r prior_rel
		} <<<"$prior_info"
		if [[ "$prior_status" == "published-but-verification-failed" && "$prior_reason" != "download-failed" ]]; then
			die "outcome journal $outcome_file records $prior_status ($prior_reason); investigate before clearing"
		fi
	fi
	write_flag=0
	[[ ! -f "$outcome_file" ]] || write_flag=1
	if verify_registry_publication "$write_flag" "$prior_rc" "$prior_rel"; then
		[[ ! -f "$outcome_file" ]] || write_outcome "complete" "verified-published" "$prior_rc" "$prior_rel" ""
		echo "[ok] $crate $version verified on registry ($verified)"
		exit 0
	fi
	if [[ "$prior_rel" == "true" || "$prior_status" == "outcome-unknown" ]]; then
		die "$crate@$version is not on the index yet (status: outcome-unknown; approved sha256 $verified)"
	fi
	die "$crate@$version is not on the index (status: not-published)"
fi

if [[ "$publish" == 1 && ( -e "$outcome_file" || -L "$outcome_file" ) ]]; then
	existing_info="$(validate_existing_outcome)"
	IFS= read -r existing_status <<<"$existing_info"
	if [[ "$existing_status" != "not-published" ]]; then
		die "unresolved or completed publication outcome ($existing_status) in $outcome_file; run release-crate-publish.sh --verify-published $crate before any retry"
	fi
fi

while IFS= read -r predecessor; do
	[[ "$predecessor" != "$crate" ]] || break
	indexed "$predecessor" || die "$predecessor@$version is not on the index; publish it first"
done <"$root/config/release/publishable-crates.txt"
if indexed "$crate"; then
	die "$crate@$version is already on the index"
fi

# 2. Package without compiling; it must equal the CI-verified archive.
home="$(fresh_home)"
registry_config >"$home/config.toml"
pkg_target="$scratch/pkg-target"
(cd "$source_tree" && env -i PATH="$toolchain_bin:$PATH" HOME="$home" CARGO_HOME="$home" \
	CARGO_TARGET_DIR="$pkg_target" \
	RUSTUP_HOME="$rustup_home" \
	RUSTUP_TOOLCHAIN="$msrv" \
	RUSTC="$toolchain_bin/rustc" \
	"$toolchain_bin/cargo" package --no-verify --locked -p "$crate" >/dev/null)
archive="$pkg_target/package/$crate-$version.crate"
"$python_bin" -I -B "$root/scripts/release-crates.py" vcs-info "$archive" "$crate" "$version" "$commit" "crates/$crate"
[[ "$(release_hash sha256 "$archive")" == "$verified" ]] ||
	die "$crate package differs from the CI-verified archive"
[[ -z "$(git -C "$source_tree" status --porcelain --untracked-files=all)" ]] || die 'packaging changed the release source'
if [[ "$publish" == 0 ]]; then
	echo "[ok] $crate $version packages to the CI-verified archive ($verified); nothing uploaded"
	exit 0
fi

# 3. Upload through the release provider only.
[[ "$token_file" == /* && -f "$token_file" && -s "$token_file" && ! -L "$token_file" ]] ||
	die 'RECORDPRIMS_CARGO_TOKEN_FILE must name a regular file outside the repository holding the registry token'
"$python_bin" -I -B "$root/scripts/surface-catalog-path.py" "$token_file" "${repo_roots[@]}" "$source_tree" >/dev/null 2>&1 ||
	die 'RECORDPRIMS_CARGO_TOKEN_FILE must be outside this repository and its worktrees'
if [[ "$index_url" != "$crates_io_index" ]]; then
	"$python_bin" -I -B -c 'import pathlib,sys; sys.exit(0 if pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").strip() == "dummy-token" else 1)' "$token_file" ||
		die 'test registry requires the synthetic dummy-token credential'
fi

upload_home="$(fresh_home)"
provider_receipt="$upload_home/provider.receipt.jsonl"
if [[ -n "$provider_log" ]]; then
	validate_external_target_path "$provider_log" "RECORDPRIMS_CARGO_PROVIDER_LOG"
	if [[ -L "$provider_log" || ( -e "$provider_log" && ! -f "$provider_log" ) ]]; then
		die 'RECORDPRIMS_CARGO_PROVIDER_LOG must name a regular file path'
	fi
fi

if [[ -t 0 ]]; then
	printf 'Publish %s %s (sha256 %s)? Type the crate name to continue: ' "$crate" "$version" "$verified"
	read -r answer
	[[ "$answer" == "$crate" ]] || die "publication of $crate not confirmed"
else
	[[ "${RECORDPRIMS_CRATE_PUBLISH_CONFIRM:-}" == "$crate@$version:$verified" ]] ||
		die "publication of $crate not confirmed: no terminal, and RECORDPRIMS_CRATE_PUBLISH_CONFIRM is not $crate@$version:<verified sha256>"
fi

printf '#!/bin/bash -p\nexec %q -I -B %q "$@"\n' "$python_bin" "$root/scripts/release-cargo-provider.py" >"$upload_home/provider"
chmod 0700 "$upload_home/provider"
"$python_bin" -I -B - "$upload_home/approval.json" "$index_url" "$crate" "$version" "$verified" <<'PY'
import json
import sys

with open(sys.argv[1], "w", encoding="utf-8") as handle:
    json.dump(
        {"index-url": sys.argv[2], "name": sys.argv[3], "vers": sys.argv[4], "cksum": sys.argv[5]},
        handle,
    )
PY
"$python_bin" -I -B - "$upload_home/config.toml" "$index_url" "$crates_io_index" "$upload_home/provider" <<'PYCFG'
import json
import sys

cfg_path, index_url, crates_io_index, provider_path = sys.argv[1:5]
lines = []
if index_url != crates_io_index:
    lines.append("[registries.testreg]")
    lines.append(f"index = {json.dumps(index_url)}")
lines.append("[credential-alias]")
lines.append(f"recordprims-release-provider = [{json.dumps(provider_path)}]")
lines.append("[registry]")
lines.append('global-credential-providers = ["recordprims-release-provider"]')
with open(cfg_path, "w", encoding="utf-8") as handle:
    handle.write("\n".join(lines) + "\n")
PYCFG
RUSTUP_HOME="$rustup_home" "$python_bin" -I -B "$root/scripts/check-registry-config.py" --source-root "$source_tree" >/dev/null

# Pre-create a private per-attempt credential receipt (never truncating any
# external RECORDPRIMS_CARGO_PROVIDER_LOG) and exclusively claim this attempt
# BEFORE launching Cargo so an interrupted process leaves outcome-unknown on disk.
"$python_bin" -I -B - "$provider_receipt" <<'PYRCPT'
import os
import sys

flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
fd = os.open(sys.argv[1], flags, 0o600)
try:
    os.fsync(fd)
finally:
    os.close(fd)
PYRCPT
claim_publish_attempt

upload_rc=0
(cd "$source_tree" && env -i PATH="$toolchain_bin:$PATH" HOME="$upload_home" CARGO_HOME="$upload_home" \
	CARGO_TARGET_DIR="$scratch/upload-target" \
	RUSTUP_HOME="$rustup_home" RUSTUP_TOOLCHAIN="$msrv" \
	RUSTC="$toolchain_bin/rustc" \
	CARGO_REGISTRY_CREDENTIAL_PROVIDER="recordprims-release-provider" \
	CARGO_REGISTRIES_TESTREG_CREDENTIAL_PROVIDER="recordprims-release-provider" \
	RECORDPRIMS_CARGO_APPROVAL="$upload_home/approval.json" \
	RECORDPRIMS_CARGO_TOKEN_FILE="$token_file" \
	RECORDPRIMS_CARGO_PROVIDER_RECEIPT="$provider_receipt" \
	RECORDPRIMS_CARGO_PROVIDER_LOG="$provider_log" \
	"$toolchain_bin/cargo" publish --no-verify --locked ${registry_args[@]+"${registry_args[@]}"} -p "$crate") || upload_rc=$?
[[ -z "$(git -C "$source_tree" status --porcelain --untracked-files=all)" ]] || die 'packaging changed the release source'

provider_state="$("$python_bin" -I -B - "$provider_receipt" <<'PYREL'
import json
import os
import stat
import sys

rcpt_path = sys.argv[1]
nofollow = getattr(os, "O_NOFOLLOW", 0)
released = False
fd = -1
try:
    fd = os.open(rcpt_path, os.O_RDONLY | nofollow)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        print("uncertain")
        sys.exit(0)
    with os.fdopen(fd, "r", encoding="utf-8") as handle:
        fd = -1
        for line in handle:
            if not line.strip():
                continue
            entry = json.loads(line)
            if entry.get("operation") == "publish" and entry.get("decision") == "released":
                released = True
except (OSError, json.JSONDecodeError):
    if fd >= 0:
        os.close(fd)
    print("uncertain")
    sys.exit(0)
print("released" if released else "not-released")
PYREL
)"
token_released="true"
[[ "$provider_state" != "not-released" ]] || token_released="false"

if [[ "$upload_rc" != 0 ]]; then
	if [[ "$provider_state" == "not-released" ]]; then
		write_outcome "not-published" "cargo-failed-before-token-release" "$upload_rc" "false" "" || true
		die "cargo publish exited $upload_rc before credentials were released (status: not-published)"
	fi
	write_outcome "outcome-unknown" "cargo-publish-interrupted-after-token-release" "$upload_rc" "true" "" || true
	# Inspect the registry in a subshell so any conflicting digest updates
	# outcome_file to published-but-verification-failed, while keeping interrupted
	# uploads non-zero.
	(verify_registry_publication 1 "$upload_rc" "true" >/dev/null 2>&1) || true
	cur_status="$("$python_bin" -I -B -c 'import json,sys; print(json.load(open(sys.argv[1],encoding="utf-8")).get("status","outcome-unknown"))' "$outcome_file" 2>/dev/null || echo outcome-unknown)"
	die "cargo publish exited $upload_rc after releasing credentials (status: $cur_status recorded in $outcome_file); run release-crate-publish.sh --verify-published $crate to inspect registry state before any retry"
fi

write_outcome "outcome-unknown" "awaiting-registry-verification" 0 "$token_released" "" || true
for _ in $(seq 1 "${RECORDPRIMS_INDEX_WAIT_TRIES:-60}"); do
	poll_rc=0
	index_cksum "$crate" >/dev/null 2>&1 || poll_rc=$?
	if [[ "$poll_rc" == 0 ]]; then
		break
	fi
	if [[ "$poll_rc" == 3 ]]; then
		write_outcome "published-but-verification-failed" "yanked-on-index" 0 "$token_released" "crate version is yanked on index" || true
		die "$crate@$version is yanked on the index (status: published-but-verification-failed)"
	fi
	sleep "${RECORDPRIMS_INDEX_WAIT_SECONDS:-10}"
done
if ! verify_registry_publication 1 0 "$token_released"; then
	write_outcome "outcome-unknown" "index-propagation-timeout" 0 "$token_released" "sparse index did not show version within wait window" || true
	die "$crate@$version did not appear on the index within the wait window (status: outcome-unknown recorded in $outcome_file); run release-crate-publish.sh --verify-published $crate to check registry state before any retry"
fi
write_outcome "complete" "published-and-verified" 0 "$token_released" "" || die "published archive verified, but updating $outcome_file failed"
echo "[ok] $crate $version published and verified ($verified)"
