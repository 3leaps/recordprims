#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Controls for release-index-entry.py: absent, present, last-line-wins, yanked,
# non-loopback HTTP refusal, redirect downgrade/escape refusals, proxy bypass,
# and User-Agent header.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"
# shellcheck source=scripts/release-test-env.sh
source "$root/scripts/release-test-env.sh"
PYTHON_BIN="${PYTHON:-python3}"
export PYTHONDONTWRITEBYTECODE=1

scratch="$(cd "$(mktemp -d)" && pwd -P)"
registry_pid=""
cleanup() {
	[[ -z "$registry_pid" ]] || kill "$registry_pid" 2>/dev/null || true
	rm -rf "$scratch"
}
trap cleanup EXIT

mkdir -p "$scratch/reg"
cat >"$scratch/reg/seed" <<'EOF'
recordprims {"name":"recordprims","vers":"0.1.0","deps":[],"cksum":"1111111111111111111111111111111111111111111111111111111111111111","features":{},"yanked":false}
recordprims {"name":"recordprims","vers":"0.1.0","deps":[],"cksum":"2222222222222222222222222222222222222222222222222222222222222222","features":{},"yanked":false}
recordprims {"name":"recordprims","vers":"0.0.9","deps":[],"cksum":"3333333333333333333333333333333333333333333333333333333333333333","features":{},"yanked":true}
EOF
"$PYTHON_BIN" -I -B "$root/scripts/test-registry.py" "$scratch/reg" 0 dummy-token >/dev/null 2>&1 &
registry_pid=$!
for _ in $(seq 1 50); do [[ -f "$scratch/reg/ready" ]] && break; sleep 0.1; done
port="$(cat "$scratch/reg/ready")"
index="sparse+http://127.0.0.1:$port/index/"

# HTTP without --allow-http is refused; non-loopback HTTP even with --allow-http is refused.
rc=0
"$PYTHON_BIN" -I -B "$root/scripts/release-index-entry.py" "$index" recordprims 0.1.0 >/dev/null 2>&1 || rc=$?
[[ "$rc" == 2 ]]
rc=0
"$PYTHON_BIN" -I -B "$root/scripts/release-index-entry.py" --allow-http "http://example.invalid:80/index/" recordprims 0.1.0 >/dev/null 2>&1 || rc=$?
[[ "$rc" == 2 ]]

# Present (last line wins), and ambient HTTP_PROXY is ignored.
got="$(HTTP_PROXY=http://127.0.0.1:9 http_proxy=http://127.0.0.1:9 "$PYTHON_BIN" -I -B "$root/scripts/release-index-entry.py" --allow-http "$index" recordprims 0.1.0)"
[[ "$got" == "2222222222222222222222222222222222222222222222222222222222222222" ]]

# Absent -> 1.
rc=0
"$PYTHON_BIN" -I -B "$root/scripts/release-index-entry.py" --allow-http "$index" recordprims 0.1.1 >/dev/null 2>&1 || rc=$?
[[ "$rc" == 1 ]]

# Yanked -> 3.
rc=0
"$PYTHON_BIN" -I -B "$root/scripts/release-index-entry.py" --allow-http "$index" recordprims 0.0.9 >/dev/null 2>&1 || rc=$?
[[ "$rc" == 3 ]]

# Redirect from loopback HTTP to external host is refused -> 2.
printf 'http://example.invalid:80/re/co/recordprims\n' >"$scratch/reg/redirect-to"
rc=0
"$PYTHON_BIN" -I -B "$root/scripts/release-index-entry.py" --allow-http "$index" recordprims 0.1.0 >/dev/null 2>&1 || rc=$?
[[ "$rc" == 2 ]]
rm -f "$scratch/reg/redirect-to"

# Unit controls on SafeRedirectHandler: https -> http and https -> ftp are refused.
"$PYTHON_BIN" -I -B - "$root/scripts/release-index-entry.py" <<'PY'
import importlib.util
import sys
import urllib.error
import urllib.request

spec = importlib.util.spec_from_file_location("index_entry", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

handler = mod.SafeRedirectHandler("https")
req = urllib.request.Request("https://index.crates.io/re/co/recordprims")
for bad in ("http://index.crates.io/re/co/recordprims", "http://127.0.0.1:8080/re/co/recordprims", "ftp://index.crates.io/x", "https://user:pass@index.crates.io/x"):
    try:
        handler.redirect_request(req, None, 302, "Found", {}, bad)
    except urllib.error.URLError:
        continue
    raise SystemExit(f"error: accepted unsafe redirect {bad}")
ok = handler.redirect_request(req, None, 302, "Found", {}, "https://static.crates.io/re/co/recordprims")
assert ok is not None
PY

grep -q 'recordprims-release-verify/1.0' "$scratch/reg/requests.log"

# Truncated HTTP response (IncompleteRead) and malformed status line (BadStatusLine) exit 2, never 1.
"$PYTHON_BIN" -I -B - "$root/scripts/release-index-entry.py" <<'PYPROTO'
import socket
import subprocess
import sys
import threading

script = sys.argv[1]
valid_other = b'{"name":"recordprims","vers":"0.0.8","deps":[],"cksum":"' + b"4" * 64 + b'","features":{},"yanked":false}\n'
valid_match = b'{"name":"recordprims","vers":"0.1.0","deps":[],"cksum":"' + b"5" * 64 + b'","features":{},"yanked":false}\n'
for payload in (
    b"HTTP/1.1 200 OK\r\nContent-Length: 200\r\nConnection: close\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\nConnection: close\r\n\r\n" + valid_other,
    b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\nConnection: close\r\n\r\n" + valid_match,
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nab",
    b"NOT-HTTP-STATUS\r\n\r\n",
):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve(s=srv, body=payload):
        conn, _ = s.accept()
        try:
            conn.recv(1024)
            conn.sendall(body)
        finally:
            conn.close()
            s.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    proc = subprocess.run(
        [sys.executable, "-I", "-B", script, "--allow-http", f"http://127.0.0.1:{port}/index/", "recordprims", "0.1.0"],
        capture_output=True,
        text=True,
    )
    t.join(timeout=5)
    if proc.returncode != 2:
        raise SystemExit(f"error: expected exit 2 on protocol failure, got {proc.returncode}: {proc.stderr}")
PYPROTO

echo '[ok] release-index-entry controls: last-line checksum, absent, yanked, protocol errors, loopback & redirect guards, proxy ignore, User-Agent'
