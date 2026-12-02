#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Prepare the release tag message outside the repository, never clobbering.

The message is generated, not written by hand: exactly one line,
"recordprims X.Y.Z" (the repository name and the version), followed by a
newline. `--validate-message FILE` (used by the tag scripts) refuses any other
bytes, so a tag carries exactly the message prepared for it and nothing needs
editing at tag time.

One file per release tag in RECORDPRIMS_TAG_MESSAGE_DIR, named after the tag
with "/" replaced by "__" and a ".txt" suffix.
"""

import os
import re
import stat
import sys
from pathlib import Path

REPOSITORY = "recordprims"
SEMVER = re.compile(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)")


def fail(reason: str) -> None:
    raise ValueError(reason)


def message_for(version: str) -> bytes:
    if not SEMVER.fullmatch(version):
        fail("the version must be a stable semantic version")
    return f"{REPOSITORY} {version}\n".encode()


def validate_message(data: bytes, version: str) -> None:
    expected = message_for(version)
    if data != expected:
        fail(f"tag message must be exactly {expected.decode().strip()!r} and a newline")


def tag_set(root: Path, version: str) -> list[str]:
    """The fixed release tag set: the one tag the crate and the root Go module share."""
    if not (root / "go.mod").is_file():
        fail("go.mod is required at the repository root; the release tag also releases the Go module")
    return [f"v{version}"]


def check_ancestor_safety(path: Path, immediate_parent: Path | None = None) -> None:
    if not hasattr(os, "geteuid"):
        return
    for anc in [path, *path.parents]:
        if str(anc) == "/" or not anc.exists():
            continue
        anc_stat = os.lstat(anc)
        if stat.S_ISLNK(anc_stat.st_mode):
            # POSIX symlink mode bits are dummy (0777 on Linux); safety of a
            # symlinked ancestor depends on its containing directory (visited in
            # anc.parents) and its resolved target chain.
            target = anc.resolve(strict=False)
            if target.exists():
                check_ancestor_safety(target)
            continue
        mode = stat.S_IMODE(anc_stat.st_mode)
        # System sticky temp roots (/tmp, /private/tmp, /var/tmp) are root-owned
        # 1777; every non-root-sticky ancestor must have no group/world write bits,
        # and the immediate parent itself may never be a shared sticky directory.
        if (mode & 0o022) != 0:
            is_sticky_root = (
                (anc_stat.st_mode & stat.S_ISVTX) != 0
                and anc_stat.st_uid == 0
                and (immediate_parent is None or anc != immediate_parent)
            )
            if not is_sticky_root:
                fail(
                    "RECORDPRIMS_TAG_MESSAGE_DIR and its non-sticky ancestors must not be group- or world-writable"
                )


def check_posix_dir_safety(directory: Path, resolved: Path) -> None:
    if not hasattr(os, "geteuid"):
        return
    euid = os.geteuid()
    dir_stat = os.lstat(directory)
    if dir_stat.st_uid != euid or (stat.S_IMODE(dir_stat.st_mode) & 0o022) != 0:
        fail(
            "RECORDPRIMS_TAG_MESSAGE_DIR must be owned by the current user and not group- or world-writable"
        )
    parent = resolved.parent
    parent_stat = os.lstat(parent)
    if parent_stat.st_uid != euid or (stat.S_IMODE(parent_stat.st_mode) & 0o022) != 0:
        fail(
            "RECORDPRIMS_TAG_MESSAGE_DIR parent must be owned by the current user and not group- or world-writable"
        )
    check_ancestor_safety(parent, immediate_parent=parent)
    raw_parent = directory.parent
    if raw_parent != parent and raw_parent.exists():
        raw_stat = os.lstat(raw_parent)
        if not stat.S_ISLNK(raw_stat.st_mode):
            if raw_stat.st_uid != euid or (stat.S_IMODE(raw_stat.st_mode) & 0o022) != 0:
                fail(
                    "RECORDPRIMS_TAG_MESSAGE_DIR parent must be owned by the current user and not group- or world-writable"
                )
        check_ancestor_safety(raw_parent.parent)


def check_posix_file_safety(file: Path) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(file, flags)
    try:
        file_stat = os.fstat(descriptor)
        if not stat.S_ISREG(file_stat.st_mode):
            fail(f"{file.name} must be a regular file")
        if hasattr(os, "geteuid"):
            if (
                file_stat.st_uid != os.geteuid()
                or (stat.S_IMODE(file_stat.st_mode) & 0o022) != 0
            ):
                fail(
                    f"{file.name} must be owned by the current user and not group- or world-writable"
                )
        with os.fdopen(descriptor, "rb") as handle:
            descriptor = -1
            return handle.read()
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def message_dir(root: Path, tag: str) -> Path:
    raw = os.environ.get("RECORDPRIMS_TAG_MESSAGE_DIR", "")
    directory = Path(raw)
    if (
        not raw
        or not directory.is_absolute()
        or ".." in directory.parts
        or directory.name != tag
    ):
        fail(
            "RECORDPRIMS_TAG_MESSAGE_DIR must be an absolute directory ending in the release tag"
        )
    # The directory itself must not be a symlink. Ancestors may be (macOS /tmp
    # and /var are), so the repository check uses the fully resolved path.
    if directory.is_symlink():
        fail("RECORDPRIMS_TAG_MESSAGE_DIR may not be a symlink")
    resolved = directory.resolve(strict=False)
    if resolved == root or root in resolved.parents:
        fail("RECORDPRIMS_TAG_MESSAGE_DIR must be outside the repository")
    if resolved.name != tag:
        fail("RECORDPRIMS_TAG_MESSAGE_DIR must resolve to a directory named for the release tag")
    missing: list[Path] = []
    existing = directory
    while not existing.exists() and not existing.is_symlink():
        if existing.parent == existing:
            fail("RECORDPRIMS_TAG_MESSAGE_DIR has no existing ancestor")
        missing.append(existing)
        existing = existing.parent
    if existing != directory and existing.is_symlink():
        existing_resolved = existing.resolve(strict=False)
        if not existing_resolved.exists() or not existing_resolved.is_dir():
            fail("RECORDPRIMS_TAG_MESSAGE_DIR parent must be an existing directory")
    elif existing != directory and not existing.is_dir():
        fail("RECORDPRIMS_TAG_MESSAGE_DIR parent must be an existing directory")
    if hasattr(os, "geteuid"):
        anchor_dir = existing if existing != directory else directory.parent
        anchor_resolved = anchor_dir.resolve(strict=True)
        anchor_stat = os.lstat(anchor_resolved)
        if (
            anchor_stat.st_uid != os.geteuid()
            or (stat.S_IMODE(anchor_stat.st_mode) & 0o022) != 0
        ):
            fail(
                "RECORDPRIMS_TAG_MESSAGE_DIR parent must be owned by the current user and not group- or world-writable"
            )
        check_ancestor_safety(anchor_resolved, immediate_parent=anchor_resolved)
        if anchor_dir != anchor_resolved:
            raw_stat = os.lstat(anchor_dir)
            if not stat.S_ISLNK(raw_stat.st_mode):
                if (
                    raw_stat.st_uid != os.geteuid()
                    or (stat.S_IMODE(raw_stat.st_mode) & 0o022) != 0
                ):
                    fail(
                        "RECORDPRIMS_TAG_MESSAGE_DIR parent must be owned by the current user and not group- or world-writable"
                    )
            if anchor_dir.parent.exists():
                check_ancestor_safety(anchor_dir.parent)
    for comp in reversed(missing):
        os.mkdir(comp, 0o700)
        if hasattr(os, "geteuid"):
            os.chmod(comp, 0o700)
    if directory.is_symlink() or not directory.is_dir():
        fail("RECORDPRIMS_TAG_MESSAGE_DIR must be a real directory")
    check_posix_dir_safety(directory, directory.resolve(strict=True))
    return directory


def prepare() -> None:
    root = Path(__file__).resolve().parent.parent
    version = (root / "VERSION").read_text().strip()
    release_tag = os.environ.get("RECORDPRIMS_RELEASE_TAG", "")
    if release_tag != f"v{version}":
        fail("RECORDPRIMS_RELEASE_TAG must match VERSION")
    directory = message_dir(root, release_tag)
    for tag in tag_set(root, version):
        file = directory / f"{tag.replace('/', '__')}.txt"
        try:
            descriptor = os.open(
                file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
            )
        except FileExistsError:
            state = "preserved"
        else:
            with os.fdopen(descriptor, "wb") as output:
                output.write(message_for(version))
            state = "created"
        if file.is_symlink() or not file.is_file():
            fail(f"{file.name} must be a regular file")
        # An existing file is kept, never rewritten, but it must already be the
        # generated message and pass ownership/mode checks.
        validate_message(check_posix_file_safety(file), version)
        print(f"[ok] {state} {file.name}: {message_for(version).decode().strip()}")


def main() -> None:
    args = sys.argv[1:]
    if len(args) == 3 and args[0] in ("--validate-message", "--read-validated-message"):
        file = Path(args[1])
        directory = file.parent
        if directory.is_symlink() or not directory.is_dir():
            fail("RECORDPRIMS_TAG_MESSAGE_DIR must be a real directory")
        check_posix_dir_safety(directory, directory.resolve(strict=True))
        data = check_posix_file_safety(file)
        validate_message(data, args[2])
        if args[0] == "--read-validated-message":
            sys.stdout.buffer.write(data)
    elif not args:
        prepare()
    else:
        fail(
            "usage: release-prepare-tag-message.py [--validate-message|--read-validated-message FILE VERSION]"
        )


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        detail = (
            str(error)
            if isinstance(error, ValueError)
            else "unable to prepare the tag message"
        )
        print(f"error: {detail}", file=sys.stderr)
        sys.exit(1)
