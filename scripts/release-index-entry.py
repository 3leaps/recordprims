#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Read one version's entry from a sparse registry index.

Usage: release-index-entry.py [--allow-http] INDEX_URL CRATE VERSION
Prints the cksum of the version's last index line and exits 0 when not yanked;
exits 1 when absent; exits 3 when yanked; exits 2 on any other failure.
"""

import http.client
import json
import sys
import urllib.error
import urllib.parse
import urllib.request

USER_AGENT = "recordprims-release-verify/1.0 (+https://github.com/3leaps/recordprims)"
MAX_INDEX_BYTES = 16 * 1024 * 1024


def index_path(name):
    name = name.lower()
    if len(name) <= 2:
        return f"{len(name)}/{name}"
    if len(name) == 3:
        return f"3/{name[0]}/{name}"
    return f"{name[:2]}/{name[2:4]}/{name}"


def valid_endpoint(url, required_scheme):
    parsed = urllib.parse.urlsplit(url)
    if parsed.username is not None or parsed.password is not None:
        return False
    if required_scheme == "https":
        return parsed.scheme == "https" and bool(parsed.hostname)
    if required_scheme == "http":
        return parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "::1") and bool(parsed.port)
    return False


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, required_scheme):
        super().__init__()
        self.required_scheme = required_scheme

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        if not valid_endpoint(resolved, self.required_scheme):
            raise urllib.error.URLError(f"unsafe redirect refused: {resolved!r}")
        redirected = super().redirect_request(req, fp, code, msg, headers, resolved)
        if redirected is not None:
            redirected.add_unredirected_header("User-Agent", USER_AGENT)
        return redirected


def main():
    args = sys.argv[1:]
    allow_http = False
    if args[:1] == ["--allow-http"]:
        allow_http = True
        args = args[1:]
    if len(args) != 3:
        print("usage: release-index-entry.py [--allow-http] INDEX_URL CRATE VERSION", file=sys.stderr)
        return 2
    base, crate, version = args
    base = base.removeprefix("sparse+").rstrip("/") + "/"
    parsed = urllib.parse.urlsplit(base)
    if parsed.scheme == "http":
        if not allow_http or not valid_endpoint(base, "http"):
            print("error: HTTP sparse index allowed only for loopback test registries", file=sys.stderr)
            return 2
        required_scheme = "http"
    elif parsed.scheme == "https" and valid_endpoint(base, "https"):
        required_scheme = "https"
    else:
        print(f"error: unsupported or invalid index URL {base!r}", file=sys.stderr)
        return 2

    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        SafeRedirectHandler(required_scheme),
    )
    req = urllib.request.Request(base + index_path(crate), headers={"User-Agent": USER_AGENT})
    try:
        with opener.open(req, timeout=30) as response:
            cl_headers = response.headers.get_all("Content-Length") or []
            if len(cl_headers) > 1:
                print("error: conflicting Content-Length headers", file=sys.stderr)
                return 2
            expected_len = None
            if len(cl_headers) == 1:
                try:
                    expected_len = int(cl_headers[0].strip())
                except ValueError:
                    print("error: invalid Content-Length header", file=sys.stderr)
                    return 2
                if expected_len < 0 or expected_len > MAX_INDEX_BYTES:
                    print("error: index response Content-Length out of bounds", file=sys.stderr)
                    return 2
            chunks = []
            total = 0
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_INDEX_BYTES:
                    print("error: index response exceeds size limit", file=sys.stderr)
                    return 2
                chunks.append(chunk)
            if getattr(response, "length", None) not in (None, 0) or (
                expected_len is not None and total != expected_len
            ):
                print("error: truncated index response", file=sys.stderr)
                return 2
            body = b"".join(chunks).decode("utf-8")
    except urllib.error.HTTPError as error:
        if error.code in (404, 410):
            return 1
        print(f"error: index request failed: HTTP {error.code}", file=sys.stderr)
        return 2
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError, UnicodeDecodeError) as error:
        print(f"error: index request failed: {error}", file=sys.stderr)
        return 2

    found = None
    for line in body.splitlines():
        if not line.strip():
            continue
        entry = json.loads(line)
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("name"), str)
            or not isinstance(entry.get("vers"), str)
        ):
            raise ValueError("an index line is not a version entry")
        if entry["name"].lower() == crate.lower() and entry["vers"] == version:
            if not isinstance(entry.get("cksum"), str):
                raise ValueError("cksum is not a string")
            found = entry
    if found is None:
        return 1
    if found.get("yanked"):
        print("yanked", file=sys.stderr)
        return 3
    print(found["cksum"])
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, KeyError) as error:
        print(f"error: malformed index entry: {error}", file=sys.stderr)
        sys.exit(2)
