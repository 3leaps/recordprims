#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Validate the ordered crates.io publication plan against Cargo metadata.

config/release/publishable-crates.txt lists the published library crates in
registry dependency order. Every crate in the list must exist in the workspace,
enable crates.io publication, and follow every workspace crate it depends on
(including dev dependencies); every other workspace crate must stay unpublished.
"""

import json
import os
import pathlib
import shutil
import subprocess
import sys
import tarfile

if sys.version_info < (3, 11):
    sys.exit("error: release crate checks require Python 3.11 or newer")

import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
PLAN = ROOT / "config/release/publishable-crates.txt"
UNPUBLISHED = ()


def read_plan(path=PLAN):
    names = path.read_text(encoding="utf-8").splitlines()
    if not names or any(not n or n != n.strip() or n.startswith("#") for n in names):
        raise ValueError("crate list must contain one bare name per line")
    if len(names) != len(set(names)) or any(
        n != "recordprims" and not n.startswith("recordprims-") for n in names
    ):
        raise ValueError("invalid or duplicate publishable crate name")
    return names


def manifest_publish_enabled(manifest, root_manifest):
    pkg = manifest.get("package", {})
    val = pkg.get("publish")
    if val is True:
        return True
    if val == {"workspace": True}:
        return root_manifest.get("workspace", {}).get("package", {}).get("publish") is True
    return False


def validate(packages, names, manifests, root_manifest):
    by_name = {p["name"]: p for p in packages}
    if len(by_name) != len(packages):
        raise ValueError("duplicate workspace package")
    missing = [n for n in names if n not in by_name]
    if missing:
        raise ValueError(f"listed crate(s) not in this workspace: {', '.join(missing)}")
    publishable = {p["name"] for p in packages if p.get("publish") != []}
    extra = sorted(publishable - set(names))
    if extra:
        raise ValueError(
            f"publishable workspace crate(s) missing from the list: {', '.join(extra)}"
        )
    for name in names:
        if by_name[name].get("publish") is not None or not manifest_publish_enabled(
            manifests[name], root_manifest
        ):
            raise ValueError(f"{name} must explicitly enable crates.io publish = true")
        for dependency in by_name[name]["dependencies"]:
            dep = dependency["name"]
            if dep in by_name and dep not in names:
                raise ValueError(f"{name} depends on unpublished workspace crate {dep}")
            if dep in names and names.index(dep) >= names.index(name):
                raise ValueError(
                    f"{name} must follow {dep} (including dev dependencies)"
                )
    for name in UNPUBLISHED:
        if name in by_name and by_name[name].get("publish") != []:
            raise ValueError(f"{name} must remain unpublished")


def check_vcs_info(crate_file, crate, version, commit, path):
    """The packaged crate records the tagged commit and the crate's tree path."""
    member = f"{crate}-{version}/.cargo_vcs_info.json"
    with tarfile.open(crate_file, "r:gz") as archive:
        try:
            handle = archive.extractfile(member)
        except KeyError:
            handle = None
        if handle is None:
            raise ValueError(f"{crate_file} has no .cargo_vcs_info.json")
        info = json.loads(handle.read().decode("utf-8"))
    if info.get("git", {}).get("sha1") != commit:
        raise ValueError(
            f"{crate} records commit {info.get('git', {}).get('sha1')}, not {commit}"
        )
    if info.get("git", {}).get("dirty"):
        raise ValueError(f"{crate} was packaged from a dirty tree")
    if info.get("path_in_vcs") != path:
        raise ValueError(
            f"{crate} records path {info.get('path_in_vcs')!r}, not {path!r}"
        )


def unpack_crate(crate_file, dest_dir, expected_prefix):
    """Extract a .crate archive using Python 3.11.0-compatible validation of the
    effective TarInfo members resolved by tarfile (regular files and directories
    confined under expected_prefix; benign archive-level PAX metadata is allowed
    so long as every effective member passes path, type, mode, and size checks)."""
    if (
        not expected_prefix
        or "/" in expected_prefix
        or "\\" in expected_prefix
        or expected_prefix in (".", "..")
    ):
        raise ValueError(f"invalid expected crate prefix: {expected_prefix!r}")
    if (
        not os.path.isabs(dest_dir)
        or os.path.islink(dest_dir.rstrip("/"))
        or not os.path.isdir(dest_dir)
        or os.listdir(dest_dir)
    ):
        raise ValueError("destination must be an existing empty non-symlink directory")
    dest_real = os.path.realpath(dest_dir)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    seen = set()
    with tarfile.open(crate_file, "r:gz") as archive:
        members = archive.getmembers()
        if not members:
            raise ValueError(f"{crate_file} is empty")
        for member in members:
            raw_name = member.name
            if (
                not raw_name
                or raw_name.startswith("/")
                or "\\" in raw_name
                or any(ord(ch) < 32 for ch in raw_name)
            ):
                raise ValueError(f"unsafe archive member path {raw_name!r}")
            is_dir = member.type == tarfile.DIRTYPE
            is_reg = member.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
            if not (is_dir or is_reg):
                raise ValueError(f"disallowed archive member type for {raw_name!r}")
            if raw_name.endswith("/") and not is_dir:
                raise ValueError(f"non-directory archive member ends with '/': {raw_name!r}")
            trimmed = raw_name.rstrip("/")
            parts = trimmed.split("/")
            if (
                not trimmed
                or any(not seg or seg in (".", "..") for seg in parts)
                or ":" in parts[0]
                or parts[0] != expected_prefix
            ):
                raise ValueError(f"unsafe archive member path {raw_name!r}")
            rel = "/".join(parts)
            if rel in seen:
                raise ValueError(f"duplicate archive member {rel!r}")
            seen.add(rel)
            if member.size < 0:
                raise ValueError(f"negative archive member size for {raw_name!r}")
            cur = dest_real
            for seg in parts[:-1]:
                cur = os.path.join(cur, seg)
                if os.path.islink(cur):
                    raise ValueError(f"symlinked parent directory for {raw_name!r}")
                if not os.path.exists(cur):
                    os.mkdir(cur, 0o755)
                elif not os.path.isdir(cur):
                    raise ValueError(f"non-directory parent for {raw_name!r}")
            target = os.path.join(cur, parts[-1])
            parent_real = os.path.realpath(os.path.dirname(target))
            if parent_real != dest_real and not parent_real.startswith(dest_real + os.sep):
                raise ValueError(f"archive member escapes destination: {raw_name!r}")
            if is_dir:
                if os.path.islink(target):
                    raise ValueError(f"symlink at directory target {raw_name!r}")
                if not os.path.exists(target):
                    os.mkdir(target, 0o755)
                elif not os.path.isdir(target):
                    raise ValueError(f"file conflicts with directory {raw_name!r}")
            else:
                if len(parts) < 2:
                    raise ValueError(f"regular file outside crate directory: {raw_name!r}")
                mode = 0o755 if (member.mode & 0o111) else 0o644
                src = archive.extractfile(member)
                if src is None:
                    raise ValueError(f"unreadable archive member {raw_name!r}")
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, mode)
                written = 0
                try:
                    with src:
                        while True:
                            chunk = src.read(65536)
                            if not chunk:
                                break
                            off = 0
                            while off < len(chunk):
                                off += os.write(fd, chunk[off:])
                            written += len(chunk)
                finally:
                    os.close(fd)
                if written != member.size:
                    raise ValueError(f"size mismatch extracting {raw_name!r}")
    manifest_path = os.path.join(dest_real, expected_prefix, "Cargo.toml")
    if os.path.islink(manifest_path) or not os.path.isfile(manifest_path):
        raise ValueError("unpacked crate archive has no Cargo.toml")


def inside_tree(candidate: pathlib.Path, tree: pathlib.Path) -> bool:
    tree_st = os.stat(tree)
    tree_id = (tree_st.st_dev, tree_st.st_ino)
    for spelled in (pathlib.Path(os.path.abspath(candidate)), candidate.resolve()):
        for anc in (spelled, *spelled.parents):
            try:
                st = os.stat(anc)
            except OSError:
                continue
            if (st.st_dev, st.st_ino) == tree_id:
                return True
    return False


def main():
    args = sys.argv[1:]
    if len(args) == 6 and args[0] == "vcs-info":
        check_vcs_info(*args[1:])
        return
    if len(args) == 4 and args[0] == "unpack":
        unpack_crate(*args[1:])
        return
    source_root = ROOT
    if args[:1] == ["--source-root"]:
        if len(args) != 3:
            raise ValueError("expected verified source root and mode")
        source_root = pathlib.Path(args[1]).resolve()
        args = args[2:]
    names = read_plan(source_root / "config/release/publishable-crates.txt")
    command = ["cargo", "metadata", "--no-deps", "--format-version", "1", "--locked"]
    environment = None
    toolchain = os.environ.get("RECORDPRIMS_RELEASE_TOOLCHAIN")
    if toolchain:
        cargo = shutil.which("cargo")
        isolated = os.environ.get("RECORDPRIMS_RELEASE_CARGO_ISOLATED", "")
        raw_rustup = os.environ.get("RUSTUP_HOME") or os.path.join(os.path.expanduser("~"), ".rustup")
        if (
            not cargo
            or not isolated.startswith("/")
            or not os.path.isdir(isolated)
            or not os.path.isabs(raw_rustup)
            or os.path.islink(raw_rustup.rstrip("/"))
            or not os.path.isdir(raw_rustup)
            or inside_tree(pathlib.Path(raw_rustup), source_root)
        ):
            raise ValueError("cargo, an isolated Cargo directory, and an external RUSTUP_HOME are required")
        command[0] = cargo
        os.makedirs(isolated + "/home", exist_ok=True)
        os.makedirs(isolated + "/cargo", exist_ok=True)
        environment = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": isolated + "/home",
            "CARGO_HOME": isolated + "/cargo",
            "RUSTUP_HOME": str(pathlib.Path(raw_rustup).resolve()),
            "RUSTUP_TOOLCHAIN": toolchain,
        }
    metadata = json.loads(subprocess.check_output(command, cwd=source_root, env=environment))
    packages = metadata["packages"]
    for package in packages:
        if not pathlib.Path(package["manifest_path"]).resolve().is_relative_to(source_root):
            raise ValueError("workspace package escapes verified source")
        for dependency in package["dependencies"]:
            if dependency.get("path") and not pathlib.Path(
                dependency["path"]
            ).resolve().is_relative_to(source_root):
                raise ValueError("path dependency escapes verified source")
    root_manifest = tomllib.loads((source_root / "Cargo.toml").read_text(encoding="utf-8"))
    manifests = {
        p["name"]: tomllib.loads(pathlib.Path(p["manifest_path"]).read_text(encoding="utf-8"))
        for p in packages
    }
    validate(packages, names, manifests, root_manifest)
    version = (source_root / "VERSION").read_text(encoding="utf-8").strip()
    by_name = {p["name"]: p for p in packages}
    wrong = [n for n in names if by_name[n]["version"] != version]
    if wrong:
        raise ValueError(f"crate version differs from VERSION {version}: {', '.join(wrong)}")
    if args == ["list"]:
        print("\n".join(names))
    elif args == ["check"]:
        print(f"[ok] release-crates: {', '.join(names)} at {version}")
    else:
        raise ValueError("usage: release-crates.py [--source-root DIR] check|list | vcs-info FILE CRATE VERSION COMMIT PATH")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError, tarfile.TarError, json.JSONDecodeError) as error:
        detail = str(error) if isinstance(error, ValueError) else f"cannot validate crate plan: {error}"
        sys.exit(f"error: {detail}")
