#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Check a CI crate verification record and unpack verified CI artifact zips.

Usage:
  release-crate-record.py check RECORD ARCHIVE --tag T --object O
      --commit C --workflow-sha256 W --crate N --version V --registry R
  release-crate-record.py check-artifact META RECORD ARCHIVE --tag T --object O
      --commit C --workflow-sha256 W --crate N --version V
  release-crate-record.py unpack-artifact ZIP_FILE DEST_DIR CRATE VERSION
      --expected-zip-sha256 HEX
"""

import hashlib
import json
import os
import re
import stat
import sys
import zipfile

RECORD_KEYS = {
    "format",
    "repository",
    "tag",
    "object",
    "commit",
    "workflow_sha256",
    "crate",
    "version",
    "cargo",
    "registry",
    "sha256",
    "run_id",
    "run_attempt",
}

ARTIFACT_KEYS = {
    "format",
    "repository",
    "tag",
    "object",
    "commit",
    "workflow_sha256",
    "crate",
    "version",
    "run_id",
    "run_attempt",
    "artifact_id",
    "artifact_name",
    "artifact_sha256",
    "record_sha256",
    "crate_sha256",
}

MAX_ARTIFACT_UNCOMPRESSED = 64 * 1024 * 1024


def fail(reason):
    raise ValueError(reason)


def sha256_file(path):
    if os.path.islink(path) or not os.path.isfile(path):
        fail("expected a regular file, not a link")
    h = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def check_record(args):
    if len(args) != 16:
        fail(
            "usage: release-crate-record.py check RECORD ARCHIVE --tag T --object O --commit C --workflow-sha256 W --crate N --version V --registry R"
        )
    record_path, archive_path = args[0], args[1]
    opts = args[2:]
    if len(opts) % 2 != 0:
        fail("malformed options")
    options = dict(zip(opts[0::2], opts[1::2]))
    expected = {
        "tag": options.get("--tag"),
        "object": options.get("--object"),
        "commit": options.get("--commit"),
        "workflow_sha256": options.get("--workflow-sha256"),
        "crate": options.get("--crate"),
        "version": options.get("--version"),
        "registry": options.get("--registry"),
    }
    if None in expected.values():
        fail("missing expected identity")
    for path in (record_path, archive_path):
        if os.path.islink(path) or not os.path.isfile(path):
            fail("the record and archive must be regular files, not links")
    with open(record_path, encoding="utf-8") as handle:
        record = json.load(handle)
    if not isinstance(record, dict) or set(record) != RECORD_KEYS:
        fail("malformed crate verification record")
    if (
        record["format"] != "recordprims-crate-verification/v0"
        or record["repository"] != "3leaps/recordprims"
    ):
        fail("crate verification record format or repository mismatch")
    if not re.fullmatch(r"[0-9a-f]{64}", str(record.get("workflow_sha256", ""))):
        fail("malformed workflow_sha256 in crate verification record")
    for key, value in expected.items():
        if record[key] != value:
            fail(f"crate verification record {key} differs from this release")
    for str_key in ("cargo", "run_id", "run_attempt"):
        if not isinstance(record[str_key], str) or not record[str_key]:
            fail(f"malformed crate verification record {str_key}")
    if expected["registry"] == "crates-io":
        if not re.fullmatch(r"[1-9][0-9]*", record["run_id"]) or not re.fullmatch(
            r"[1-9][0-9]*", record["run_attempt"]
        ):
            fail("crates.io verification record requires numeric CI run_id and run_attempt")
    if not re.fullmatch(r"[0-9a-f]{64}", record["sha256"]):
        fail("malformed digest")
    digest = sha256_file(archive_path)
    if digest != record["sha256"]:
        fail("the downloaded archive does not have the recorded digest")
    print(record["sha256"])


def check_artifact_meta(args):
    if len(args) != 15:
        fail(
            "usage: release-crate-record.py check-artifact META RECORD ARCHIVE --tag T --object O --commit C --workflow-sha256 W --crate N --version V"
        )
    meta_path, record_path, archive_path = args[0], args[1], args[2]
    opts = args[3:]
    options = dict(zip(opts[0::2], opts[1::2]))
    expected = {
        "tag": options.get("--tag"),
        "object": options.get("--object"),
        "commit": options.get("--commit"),
        "workflow_sha256": options.get("--workflow-sha256"),
        "crate": options.get("--crate"),
        "version": options.get("--version"),
    }
    if None in expected.values():
        fail("missing expected artifact identity")
    for path in (meta_path, record_path, archive_path):
        if os.path.islink(path) or not os.path.isfile(path):
            fail("the artifact metadata, record, and archive must be regular files")
    with open(meta_path, encoding="utf-8") as handle:
        meta = json.load(handle)
    with open(record_path, encoding="utf-8") as handle:
        record = json.load(handle)
    if not isinstance(meta, dict) or set(meta) != ARTIFACT_KEYS:
        fail("malformed crate artifact metadata")
    if (
        meta["format"] != "recordprims-crate-artifact/v0"
        or meta["repository"] != "3leaps/recordprims"
        or meta["artifact_name"] != f"crate-{expected['crate']}"
    ):
        fail("crate artifact metadata format, repository, or artifact_name mismatch")
    for key, value in expected.items():
        if meta[key] != value:
            fail(f"crate artifact metadata {key} differs from this release")
    if not isinstance(meta["artifact_id"], int) or isinstance(meta["artifact_id"], bool) or meta["artifact_id"] <= 0:
        fail("crate artifact metadata requires positive integer artifact_id")
    if (
        meta["run_id"] != record.get("run_id")
        or meta["run_attempt"] != record.get("run_attempt")
        or not re.fullmatch(r"[1-9][0-9]*", str(meta["run_id"]))
        or not re.fullmatch(r"[1-9][0-9]*", str(meta["run_attempt"]))
    ):
        fail("crate artifact metadata run_id/run_attempt mismatch")
    for hex_key in ("artifact_sha256", "record_sha256", "crate_sha256"):
        if not re.fullmatch(r"[0-9a-f]{64}", str(meta.get(hex_key, ""))):
            fail(f"malformed {hex_key} in crate artifact metadata")
    if sha256_file(record_path) != meta["record_sha256"]:
        fail("local verification record does not match recorded artifact metadata")
    if sha256_file(archive_path) != meta["crate_sha256"] or meta["crate_sha256"] != record.get("sha256"):
        fail("local crate archive does not match recorded artifact metadata")
    print(f"{meta['artifact_id']} {meta['artifact_sha256']}")


def unpack_artifact(args):
    if len(args) != 6 or args[4] != "--expected-zip-sha256":
        fail(
            "usage: release-crate-record.py unpack-artifact ZIP_FILE DEST_DIR CRATE VERSION --expected-zip-sha256 HEX"
        )
    zip_path, dest_dir, crate, version, _, expected_zip_sha = args
    if not re.fullmatch(r"[0-9a-f]{64}", expected_zip_sha):
        fail("expected-zip-sha256 must be 64 lowercase hex characters")
    got_zip_sha = sha256_file(zip_path)
    if got_zip_sha != expected_zip_sha:
        fail("downloaded CI artifact zip digest does not match GitHub artifact metadata")
    expected_members = {f"{crate}-{version}.crate", f"{crate}.identity.json"}
    os.makedirs(dest_dir, exist_ok=True)
    seen = set()
    total = 0
    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        for info in infos:
            name = info.filename
            mode = (info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                fail("unsafe artifact entry: symlink")
            if info.is_dir() or "/" in name or "\\" in name or name in ("", ".", ".."):
                fail("artifact holds other entries than the package and its record")
            if name in seen or name not in expected_members:
                fail("artifact holds other entries than the package and its record")
            seen.add(name)
            total += info.file_size
            if total > MAX_ARTIFACT_UNCOMPRESSED:
                fail("artifact exceeds uncompressed size limit")
        if seen != expected_members:
            fail("artifact holds other entries than the package and its record")
        for name in sorted(expected_members):
            out_file = os.path.join(dest_dir, name)
            if os.path.lexists(out_file):
                fail("destination artifact file already exists")
            data = zf.read(name)
            with open(out_file, "wb") as handle:
                handle.write(data)


def main():
    args = sys.argv[1:]
    if not args:
        fail("subcommand required")
    cmd, rest = args[0], args[1:]
    if cmd == "check":
        check_record(rest)
    elif cmd == "check-artifact":
        check_artifact_meta(rest)
    elif cmd == "unpack-artifact":
        unpack_artifact(rest)
    else:
        fail(f"unknown subcommand {cmd!r}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, json.JSONDecodeError, zipfile.BadZipFile) as error:
        sys.exit(f"error: {error}")
