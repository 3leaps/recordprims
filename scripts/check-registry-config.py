#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Refuse Cargo configuration that substitutes sources or runs commands."""

import os
from pathlib import Path
import sys
import tomllib

SAFE_TABLES = {"net", "http", "term", "cargo-new", "profile", "future-incompat-report", "cache"}
COMMAND_KEYS = {
    ("build", "rustc"),
    ("build", "rustc-wrapper"),
    ("build", "rustc-workspace-wrapper"),
    ("build", "rustdoc"),
    ("build", "target-dir"),
    ("registry", "credential-provider"),
    ("registry", "global-credential-providers"),
}
SAFE_BUILD_KEYS = {"jobs", "incremental", "pipelining"}
SAFE_REGISTRY_KEYS = {"default", "token"}
SOURCE_TABLES = {"patch", "replace", "source", "include", "paths"}
COMMAND_ENV = {
    "RUSTFLAGS",
    "RUSTDOCFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_ENCODED_RUSTDOCFLAGS",
    "RUSTC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTDOC",
    "RUSTUP_TOOLCHAIN",
    "CARGO",
    "CARGO_TARGET_DIR",
    "CARGO_REGISTRY_CREDENTIAL_PROVIDER",
    "CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS",
    "CARGO_REGISTRY_INDEX",
    "CARGO_REGISTRY_DEFAULT",
}
COMMAND_ENV_PREFIXES = (
    "LD_",
    "DYLD_",
    "CARGO_BUILD_",
    "CARGO_TARGET_",
    "CARGO_ALIAS_",
    "CARGO_SOURCE_",
    "CARGO_HOST_",
    "CARGO_ENV_",
)


def refused_env(name):
    if name in COMMAND_ENV or name.startswith(COMMAND_ENV_PREFIXES):
        return True
    if name.startswith("CARGO_REGISTRIES_"):
        return not name.endswith("_TOKEN")
    return False


def validate(config, environment):
    for name in environment:
        if refused_env(name):
            raise ValueError("Cargo source or command environment overrides are forbidden")
    if "RUSTUP_HOME" in environment:
        rh = environment["RUSTUP_HOME"]
        if not rh or not os.path.isabs(rh):
            raise ValueError("RUSTUP_HOME must be an absolute path")
    for table, value in config.items():
        if table in SOURCE_TABLES:
            raise ValueError("Cargo patch/source overrides are forbidden for registry operations")
        if table == "build":
            if any((table, key) in COMMAND_KEYS or key not in SAFE_BUILD_KEYS for key in value):
                raise ValueError("Cargo build configuration may not name a program or path")
        elif table == "registry":
            if any((table, key) in COMMAND_KEYS or key not in SAFE_REGISTRY_KEYS for key in value):
                raise ValueError("Cargo registry configuration may not name an index or command")
        elif table == "registries":
            for registry in value.values():
                if any(key != "token" for key in registry):
                    raise ValueError("Cargo registry index or command overrides are forbidden")
        elif table not in SAFE_TABLES:
            raise ValueError(f"Cargo configuration table [{table}] is not allowed for registry operations")


def config_files(directory):
    for name in ("config", "config.toml"):
        path = directory / name
        if path.exists() or path.is_symlink():
            if not path.is_file() or path.is_symlink():
                raise ValueError("Cargo configuration must be a regular readable file")
            yield path


def validate_source(root):
    for dirpath, dirnames, _ in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git", "target")]
        directory = Path(dirpath)
        if directory.name.casefold() == ".cargo" and any(config_files(directory)):
            raise ValueError("the release source may not carry Cargo configuration")
    for manifest in root.glob("crates/*/Cargo.toml"):
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        if "cargo-features" in data or "cargo_features" in data:
            raise ValueError("cargo-features is not allowed in the release source")
        package = data.get("package", {})
        if (
            package.get("build") not in (None, False)
            or "metabuild" in package
            or (manifest.parent / "build.rs").exists()
        ):
            raise ValueError("a release crate may not have a build script")


def inside_tree(candidate: Path, tree: Path) -> bool:
    tree_st = os.stat(tree)
    tree_id = (tree_st.st_dev, tree_st.st_ino)
    for spelled in (Path(os.path.abspath(candidate)), candidate.resolve()):
        for anc in (spelled, *spelled.parents):
            try:
                st = os.stat(anc)
            except OSError:
                continue
            if (st.st_dev, st.st_ino) == tree_id:
                return True
    return False


def main():
    root = Path(__file__).resolve().parent.parent
    source_root = None
    if sys.argv[1:]:
        if len(sys.argv) != 3 or sys.argv[1] != "--source-root":
            raise ValueError("expected optional verified source root")
        source_root = Path(sys.argv[2]).resolve()
    home = Path(os.environ.get("CARGO_HOME", str(Path.home() / ".cargo")))
    if not home.is_absolute():
        raise ValueError("Cargo home must be absolute for registry operations")
    tree = source_root or root
    if inside_tree(home, tree):
        raise ValueError("Cargo home must be outside the release source")
    home = home.resolve()
    if "RUSTUP_HOME" in os.environ:
        rh_raw = Path(os.environ["RUSTUP_HOME"])
        if not rh_raw.is_absolute() or rh_raw.is_symlink() or not rh_raw.is_dir():
            raise ValueError("RUSTUP_HOME must be an existing non-symlink absolute directory")
        if inside_tree(rh_raw, tree):
            raise ValueError("RUSTUP_HOME must be outside the release source")
    validate({}, os.environ)
    manifest = tomllib.loads((tree / "Cargo.toml").read_text(encoding="utf-8"))
    if any(name in manifest for name in ("patch", "replace", "cargo-features", "cargo_features")):
        raise ValueError("Cargo patch/source overrides are forbidden for registry operations")
    for path in config_files(home):
        validate(tomllib.loads(path.read_text(encoding="utf-8")), os.environ)
    if source_root is not None:
        validate_source(source_root)
    for directory in (path / ".cargo" for path in [tree, *tree.parents]):
        try:
            if home.exists() and directory.exists() and os.path.samefile(directory, home):
                continue
        except OSError:
            pass
        if directory == home:
            continue
        if source_root is not None and directory != tree / ".cargo" and any(config_files(directory)):
            raise ValueError("Cargo configuration in an ancestor of the release source is forbidden")
        for path in config_files(directory):
            validate(tomllib.loads(path.read_text(encoding="utf-8")), os.environ)
    print("[ok] Cargo configuration has no source substitutions or commands")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as error:
        detail = (
            str(error)
            if isinstance(error, ValueError) and not isinstance(error, tomllib.TOMLDecodeError)
            else "invalid or unreadable Cargo configuration"
        )
        sys.exit("error: " + detail)
