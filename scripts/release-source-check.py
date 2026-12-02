#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Check the tagged release source before any Cargo command runs on it.

Usage: release-source-check.py <commit> [--repo DIR [--worktree TREE]]
"""

import pathlib
import re
import subprocess
import sys
import tomllib

TARGET_TABLES = ("lib", "bin", "test", "bench", "example")
PATH_KEYS = ("readme", "license-file", "license_file", "include", "exclude", "build", "metabuild")
DEPENDENCY_TABLES = (
    "dependencies",
    "dev-dependencies",
    "dev_dependencies",
    "build-dependencies",
    "build_dependencies",
)
ALLOWED_UNSET_GITATTRS = frozenset(
    (
        "-filter",
        "-ident",
        "-working-tree-encoding",
        "-diff",
        "-merge",
    )
)
ALLOWED_GITATTR_TOKENS = ALLOWED_UNSET_GITATTRS | frozenset(
    (
        "text",
        "-text",
        "text=auto",
        "eol=lf",
        "eol=crlf",
        "binary",
        "export-ignore",
        "-export-ignore",
    )
)
AMBIGUOUS_GITATTR_RE = re.compile(
    r"^(?:[-!])?(?:text|eol|filter|ident|working-tree-encoding|diff|merge)=(?:unset|set|unspecified)$"
)
FORBIDDEN_GITATTR_RE = re.compile(
    r"(?:^|[-!])(?:filter|ident|working-tree-encoding|diff|merge)(?:$|=)"
)


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True).stdout


def entries(repo, commit):
    raw = git(repo, "ls-tree", "-r", "-z", "--full-tree", commit)
    for record in raw.split(b"\0"):
        if not record:
            continue
        meta, path = record.split(b"\t", 1)
        mode, kind, oid = meta.split(b" ")
        yield mode.decode(), kind.decode(), oid.decode(), path.decode("utf-8", "surrogateescape")


def contained_path(value):
    if not value or ":" in value:
        return False
    path = pathlib.PurePosixPath(value)
    return not path.is_absolute() and ".." not in path.parts and "\\" not in value


def contained_glob(value):
    """Cargo include/exclude globs allow an optional leading '!' negation and
    at most one leading '/' anchoring at the crate root; '//', '..', '\\' and
    ':' (drive letters) are refused."""
    if not isinstance(value, str) or not value:
        return False
    trimmed = value[1:] if value.startswith("!") else value
    if not trimmed or trimmed.startswith("!") or trimmed.startswith("//"):
        return False
    if trimmed.startswith("/"):
        trimmed = trimmed[1:]
    return contained_path(trimmed)


def check_paths(path, table, label):
    for key in PATH_KEYS:
        if key not in table:
            continue
        value = table[key]
        if isinstance(value, dict):
            raise ValueError(f"{path}: {label}.{key} may not be inherited from the workspace")
        if key == "metabuild":
            raise ValueError(f"{path}: metabuild is not allowed in the release source")
        if key == "build":
            if value is not False:
                raise ValueError(f"{path}: a build script is not allowed in the release source")
        elif key in ("readme", "license-file", "license_file"):
            if not isinstance(value, (str, bool)) or (
                isinstance(value, str) and not contained_path(value)
            ):
                raise ValueError(f"{path}: {label}.{key} must stay inside the crate")
        else:
            if (
                not isinstance(value, list)
                or not value
                or any(not contained_glob(v) for v in value)
            ):
                raise ValueError(f"{path}: {label}.{key} entries must stay inside the crate")


def dependency_tables(data):
    for name in DEPENDENCY_TABLES:
        if name in data:
            yield name, data[name]
    if "dependencies" in data.get("workspace", {}):
        yield "workspace.dependencies", data["workspace"]["dependencies"]
    for target, table in data.get("target", {}).items():
        for name in DEPENDENCY_TABLES:
            if name in table:
                yield f"target.{target}.{name}", table[name]


def check_dependencies(path, data, manifests):
    for key in ("patch", "replace"):
        if key in data:
            raise ValueError(f"{path}: [{key}] is not allowed in the release source")
    if "workspace" in data.get("package", {}):
        raise ValueError(f"{path}: package.workspace is not allowed in the release source")
    base = pathlib.PurePosixPath(path).parent
    for label, table in dependency_tables(data):
        if not isinstance(table, dict):
            raise ValueError(f"{path}: [{label}] must be a table")
        for name, spec in table.items():
            if not isinstance(spec, dict):
                continue
            for key in ("git", "registry", "registry-index", "registry_index", "branch", "tag", "rev"):
                if key in spec:
                    raise ValueError(
                        f"{path}: {label}.{name} uses {key}; only crates.io or a path in the tree"
                    )
            if "path" in spec:
                value = spec["path"]
                if (
                    not isinstance(value, str)
                    or pathlib.PurePosixPath(value).is_absolute()
                    or "\\" in value
                    or ":" in value
                ):
                    raise ValueError(f"{path}: {label}.{name} path must stay inside the tree")
                target = pathlib.PurePosixPath(base, value.rstrip("/"), "Cargo.toml")
                parts = []
                for part in target.parts:
                    if part == "..":
                        if not parts:
                            raise ValueError(f"{path}: {label}.{name} path must stay inside the tree")
                        parts.pop()
                    elif part != ".":
                        parts.append(part)
                if "/".join(parts) not in manifests:
                    raise ValueError(f"{path}: {label}.{name} path must name a crate in the tree")


def check_manifest(path, data):
    if "project" in data:
        raise ValueError(f"{path}: the legacy [project] table is not allowed; use [package]")
    for feat_key in ("cargo-features", "cargo_features"):
        if feat_key in data:
            raise ValueError(f"{path}: {feat_key} is not allowed in the release source")
    check_paths(path, data.get("package", {}), "package")
    check_paths(path, data.get("workspace", {}).get("package", {}), "workspace.package")
    for table in TARGET_TABLES:
        targets = data.get(table, [])
        for target in [targets] if isinstance(targets, dict) else targets:
            value = target.get("path")
            if isinstance(value, str) and not contained_path(value):
                raise ValueError(f"{path}: [{table}] path must stay inside the crate")
            kinds = []
            for key in ("crate-type", "crate_type"):
                value = target.get(key, [])
                kinds += [value] if isinstance(value, str) else list(value)
            if target.get("proc-macro") or target.get("proc_macro") or "proc-macro" in kinds:
                raise ValueError(f"{path}: a procedural macro is not allowed in the release source")
    members = data.get("workspace", {}).get("members", [])
    for member in members:
        if not isinstance(member, str) or not contained_path(member) or not member.startswith("crates/"):
            raise ValueError(f"{path}: workspace members must be under crates/")


def check_gitattributes(path, raw_bytes):
    for b in raw_bytes:
        if not (b in (0x09, 0x0A) or 0x20 <= b <= 0x7E):
            raise ValueError(
                f"{path}: non-ASCII or control byte 0x{b:02X} is not allowed in .gitattributes"
            )
    text = raw_bytes.decode("ascii")
    for raw in text.split("\n"):
        line = raw.strip(" \t")
        if not line or line.startswith("#"):
            continue
        if line.startswith("[attr]"):
            raise ValueError(f"{path}: attribute macros are not allowed in the release source")
        if '"' in line:
            raise ValueError(f"{path}: quoted gitattributes patterns are not allowed in the release source")
        tokens = re.split(r"[ \t]+", line)
        for attr in tokens[1:]:
            if AMBIGUOUS_GITATTR_RE.match(attr):
                raise ValueError(f"{path}: ambiguous gitattribute {attr!r} is not allowed in the release source")
            if attr in ALLOWED_UNSET_GITATTRS:
                continue
            if FORBIDDEN_GITATTR_RE.search(attr):
                raise ValueError(f"{path}: gitattribute {attr!r} is not allowed in the release source")
            if attr not in ALLOWED_GITATTR_TOKENS:
                raise ValueError(f"{path}: gitattribute {attr!r} is not allowed in the release source")


def check(repo, commit):
    manifests = []
    gitattrs = []
    folded_paths = {}
    for mode, kind, _oid, path in entries(repo, commit):
        parts = pathlib.PurePosixPath(path).parts
        folded = [part.casefold() for part in parts]
        name = folded[-1]
        if "/".join(folded) in folded_paths:
            raise ValueError(
                f"{path}: collides with {folded_paths['/'.join(folded)]} on a case-insensitive filesystem"
            )
        folded_paths["/".join(folded)] = path
        if mode == "120000":
            raise ValueError(f"{path}: symlinks are not allowed in the release source")
        if kind == "commit":
            raise ValueError(f"{path}: submodules are not allowed in the release source")
        if name in ("rust-toolchain", "rust-toolchain.toml"):
            raise ValueError(f"{path}: a toolchain selector is not allowed in the release source")
        if name == ".lfsconfig":
            raise ValueError(f"{path}: Git LFS configuration is not allowed in the release source")
        if name == ".gitattributes":
            gitattrs.append(path)
        if ".cargo" in folded:
            raise ValueError(f"{path}: Cargo configuration is not allowed in the release source")
        if name == "build.rs":
            raise ValueError(f"{path}: a build script is not allowed in the release source")
        if name == "cargo.toml":
            if parts[-1] != "Cargo.toml":
                raise ValueError(f"{path}: a manifest must be named exactly Cargo.toml")
            manifests.append(path)
    for attr_path in gitattrs:
        check_gitattributes(attr_path, git(repo, "cat-file", "blob", f"{commit}:{attr_path}"))
    parsed = {}
    for path in manifests:
        data = tomllib.loads(git(repo, "cat-file", "blob", f"{commit}:{path}").decode("utf-8"))
        check_manifest(path, data)
        check_dependencies(path, data, set(manifests))
        parsed[path] = data
    plan = (
        git(repo, "cat-file", "blob", f"{commit}:config/release/publishable-crates.txt")
        .decode("utf-8")
        .splitlines()
    )
    if not plan or any(not c or c != c.strip() or c.startswith("#") for c in plan):
        raise ValueError("config/release/publishable-crates.txt must hold bare crate names")
    for crate in plan:
        path = f"crates/{crate}/Cargo.toml"
        if parsed.get(path, {}).get("package", {}).get("name") != crate:
            raise ValueError(f"published crate {crate} must be at {path}")


def check_worktree(repo, commit, tree):
    root = pathlib.Path(tree)
    expected = {}
    for _mode, kind, oid, path in entries(repo, commit):
        if kind == "blob":
            expected[path] = oid
    paths = list(expected)
    for rel in paths:
        target = root / rel
        if target.is_symlink() or not target.is_file():
            raise ValueError(f"checked-out file missing or symlink: {rel}")
    hashed = (
        subprocess.run(
            ["git", "-C", repo, "hash-object", "--no-filters", "--stdin-paths"],
            input="\n".join(str(root / p) for p in paths).encode("utf-8"),
            check=True,
            capture_output=True,
        )
        .stdout.decode()
        .split()
    )
    if len(hashed) != len(paths):
        raise ValueError("could not hash the checked-out release source")
    changed = [p for p, h in zip(paths, hashed) if h != expected[p]]
    if changed:
        raise ValueError(f"checked-out bytes differ from the tagged blobs: {', '.join(changed[:5])}")


def main():
    args = sys.argv[1:]
    if len(args) == 5 and args[1] == "--repo" and args[3] == "--worktree":
        check(args[2], args[0])
        check_worktree(args[2], args[0], args[4])
        print("[ok] checked-out release source equals the tagged blobs")
        return
    repo = "."
    if len(args) == 3 and args[1] == "--repo":
        repo = args[2]
        args = args[:1]
    if len(args) != 1:
        raise ValueError("usage: release-source-check.py <commit> [--repo DIR [--worktree TREE]]")
    check(repo, args[0])
    print("[ok] release source has no toolchain selector, Cargo configuration, build script, symlink or escaping path")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, subprocess.CalledProcessError, tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
        detail = str(error) if isinstance(error, ValueError) else "unreadable release source"
        sys.exit("error: " + detail)
