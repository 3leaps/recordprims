#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Cargo credential provider that releases the registry token only for one
approved upload, syncing its audit decision before writing to stdout."""

import json
import os
import re
import stat
import sys

PLACEHOLDER = "recordprims-read-placeholder-not-a-credential"


def respond(message):
    sys.stdout.write(json.dumps(message) + "\n")
    sys.stdout.flush()


def refuse(message):
    respond({"Err": {"kind": "other", "message": message}})


def read_token_nofollow(path):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SystemExit("error: token file must be a regular file")
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = -1
            return handle.read().strip()
    finally:
        if fd >= 0:
            os.close(fd)


def append_audit(log_path, request, decision):
    if not log_path:
        return
    record = {k: request.get(k) for k in ("kind", "operation", "name", "vers", "cksum")}
    record["index-url"] = request.get("registry", {}).get("index-url")
    record["decision"] = decision
    line = (json.dumps(record) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(log_path, flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SystemExit("error: provider log must be a regular file")
        written = 0
        while written < len(line):
            written += os.write(fd, line[written:])
        os.fsync(fd)
    finally:
        os.close(fd)


def record_decision(log_path, receipt_path, request, decision):
    # Append and fsync external audit log (if configured) and private per-attempt
    # receipt BEFORE any response is written to stdout.
    append_audit(log_path, request, decision)
    append_audit(receipt_path, request, decision)


def main():
    with open(os.environ["RECORDPRIMS_CARGO_APPROVAL"], encoding="utf-8") as handle:
        approval = json.load(handle)
    if set(approval) != {"index-url", "name", "vers", "cksum"} or not re.fullmatch(
        r"[0-9a-f]{64}", approval["cksum"]
    ):
        raise SystemExit("error: malformed approval")
    log = os.environ.get("RECORDPRIMS_CARGO_PROVIDER_LOG")
    receipt = os.environ.get("RECORDPRIMS_CARGO_PROVIDER_RECEIPT")
    respond({"v": [1]})
    for line in sys.stdin:
        request = json.loads(line)
        operation = request.get("operation", request.get("kind"))
        if request.get("kind") != "get":
            record_decision(log, receipt, request, "refused")
            refuse(f"{request.get('kind')} is not supported by the release provider")
        elif operation == "read":
            record_decision(log, receipt, request, "placeholder")
            respond(
                {
                    "Ok": {
                        "kind": "get",
                        "token": PLACEHOLDER,
                        "cache": "never",
                        "operation_independent": False,
                    }
                }
            )
        elif (
            operation == "publish"
            and request.get("registry", {}).get("index-url") == approval["index-url"]
            and request.get("name") == approval["name"]
            and request.get("vers") == approval["vers"]
            and request.get("cksum") == approval["cksum"]
        ):
            token = read_token_nofollow(os.environ["RECORDPRIMS_CARGO_TOKEN_FILE"])
            if not token or any(c.isspace() or ord(c) < 32 for c in token):
                raise SystemExit("error: empty or malformed token")
            # Sync the released audit event to disk BEFORE returning the token to Cargo.
            record_decision(log, receipt, request, "released")
            respond(
                {
                    "Ok": {
                        "kind": "get",
                        "token": token,
                        "cache": "never",
                        "operation_independent": False,
                    }
                }
            )
        else:
            record_decision(log, receipt, request, "refused")
            refuse(
                f"{operation} of {request.get('name')} {request.get('vers')} with checksum {request.get('cksum')} is not approved"
            )


if __name__ == "__main__":
    if "--cargo-plugin" not in sys.argv[1:]:
        raise SystemExit("error: run by Cargo as a credential provider")
    main()
