#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Cross-language differential and bidirectional interoperability check between
# the pure-Go implementation and the Rust twin (`crates/recordprims`).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

PYTHON_BIN="${PYTHON:-python3}"

echo "Building Go and Rust differential drivers..."
cargo build --quiet --locked --example recordprims-driver

"$PYTHON_BIN" -I -B - <<'PY'
import json
import os
import shutil
import subprocess
import sys
import tempfile

root = os.getcwd()
vectors_path = os.path.join(root, "conformance", "boundary", "store-body-vectors.json")
if not os.path.isfile(vectors_path):
    raise SystemExit(f"crosscheck: missing {vectors_path}")

exe_suffix = ".exe" if os.name == "nt" else ""
rust_driver = os.path.join(root, "target", "debug", "examples", f"recordprims-driver{exe_suffix}")
if not os.path.isfile(rust_driver):
    raise SystemExit(f"crosscheck: missing {rust_driver}")

# Number tokens written into scenarios verbatim: a marker string in a scenario
# is replaced by its token. The exponent has 19 significant digits, one past
# the shape stage's exponent cap.
RAW_TOKENS = {"@zero-exp-past-cap@": "0e1" + "0" * 18}

def run_driver(driver_bin, scenarios):
    payload = "\n".join(json.dumps(s, separators=(",", ":")) for s in scenarios) + "\n"
    # json cannot spell a number token verbatim; substitute raw tokens here.
    for marker, token in RAW_TOKENS.items():
        payload = payload.replace(json.dumps(marker), token)
    proc = subprocess.run(
        [driver_bin],
        input=payload.encode("utf-8"),
        capture_output=True,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", errors="replace"))
        raise SystemExit(f"crosscheck: driver {driver_bin} exited with {proc.returncode}")
    lines = [
        line.strip()
        for line in proc.stdout.decode("utf-8").splitlines()
        if line.strip()
    ]
    if len(lines) != len(scenarios):
        raise SystemExit(
            f"crosscheck: driver {driver_bin} returned {len(lines)} lines for {len(scenarios)} scenarios"
        )
    return lines

with tempfile.TemporaryDirectory(prefix="recordprims-crosscheck-") as work_dir:
    go_driver = os.path.join(work_dir, f"go-driver{exe_suffix}")
    env = os.environ.copy()
    env["CGO_ENABLED"] = "0"
    build_proc = subprocess.run(
        ["go", "build", "-o", go_driver, "./internal/difftool"],
        cwd=root,
        env=env,
        capture_output=True,
    )
    if build_proc.returncode != 0:
        sys.stderr.write(build_proc.stderr.decode("utf-8", errors="replace"))
        raise SystemExit(f"crosscheck: go build failed with {build_proc.returncode}")

    # 1. Boundary & error-mapping vectors
    with open(vectors_path, "r", encoding="utf-8") as f:
        boundary_cases = json.load(f)

    if len(boundary_cases) < 15:
        raise SystemExit(f"crosscheck: expected >= 15 boundary scenarios, got {len(boundary_cases)}")

    go_boundary = run_driver(go_driver, boundary_cases)
    rs_boundary = run_driver(rust_driver, boundary_cases)

    for g_line, r_line in zip(go_boundary, rs_boundary):
        if g_line != r_line:
            raise SystemExit(
                f"crosscheck: Go and Rust boundary vector outputs diverged:\n"
                f"  Go:   {g_line}\n"
                f"  Rust: {r_line}"
            )

    seen_errors = set()
    seen_outcomes = set()
    for line in go_boundary:
        row = json.loads(line)
        for r in row["results"]:
            if not r["ok"]:
                seen_errors.add(r.get("error_code", ""))
            elif "outcome" in r:
                seen_outcomes.add(r["outcome"])

    required_errors = {
        "store_invalid",
        "schema",
        "journal_invalid",
        "closed",
        "clock_regression",
        "locked",
    }
    required_outcomes = {
        "absent",
        "pending",
        "superseded",
        "removed",
        "body_conflict",
        "missing",
        "protection_unknown",
        "still_referenced",
    }
    missing_err = required_errors - seen_errors
    missing_out = required_outcomes - seen_outcomes
    if missing_err:
        raise SystemExit(f"crosscheck: boundary suite did not exercise errors: {sorted(missing_err)}")
    if missing_out:
        raise SystemExit(f"crosscheck: boundary suite did not exercise outcomes: {sorted(missing_out)}")

    by_id = {json.loads(line)["id"]: json.loads(line)["results"] for line in go_boundary}
    if by_id["remove-body-still-referenced-valid-untombstoned"][6].get("outcome") != "still_referenced":
        raise SystemExit("crosscheck: expected still_referenced on valid untombstoned")
    if by_id["remove-body-protection-unknown-bad-untombstoned"][6].get("outcome") != "protection_unknown":
        raise SystemExit("crosscheck: expected protection_unknown on bad untombstoned")
    if by_id["remove-body-removed-with-reviewed-continuation"][8].get("outcome") != "removed":
        raise SystemExit("crosscheck: expected removed on reviewed continuation")
    for idx in (5, 7, 9):
        if by_id["remove-body-protection-unknown-malformed-lease-incarnation"][idx].get("outcome") != "protection_unknown":
            raise SystemExit(f"crosscheck: expected protection_unknown on malformed lease step {idx}")
    if by_id["driver-cleanup-io-detail"][0].get("detail") != "recordprims: io_error{op=unlink, class=permission}":
        raise SystemExit("crosscheck: expected cleanup detail on driver-cleanup-io-detail")

    # 2. Byte-for-byte on-disk layout differential + 3. Bidirectional cross-open
    go_dir = os.path.join(work_dir, "store-go")
    rs_dir = os.path.join(work_dir, "store-rust")
    os.mkdir(go_dir, 0o700)
    os.mkdir(rs_dir, 0o700)
    os.chmod(go_dir, 0o700)
    os.chmod(rs_dir, 0o700)

    def make_diff_scenario(store_dir):
        return {
            "id": "disk-layout-differential",
            "store_dir": store_dir,
            "steps": [
                {"op": "init", "at": "2026-10-25T12:00:00.000000Z"},
                {"op": "open", "at": "2026-10-25T12:00:01.000000Z", "pending_body_ttl_ms": 60000},
                {"op": "put_body", "data_utf8": "alpha-body\n", "media_type": "text/plain"},
                {"op": "set_clock", "at": "2026-10-25T12:00:02.000000Z"},
                {"op": "put_body", "data_utf8": "beta-body\n", "media_type": "application/octet-stream"},
                {"op": "set_clock", "at": "2026-10-25T12:02:00.000000Z"},
                {
                    "op": "remove_body",
                    "digest": "sha256:6b2e50e4d6ee6bf6b3cd7a74d8e778fa548ef9988996ef1639bc1f285aa48225",
                    "length": 11,
                    "complete_incarnation": 1,
                    "reason": "operator",
                    "provenance": {
                        "actor_kind": "agent",
                        "actor": "cleaner",
                        "supervisor": "ops-lead",
                        "model": "test-model",
                        "tool": "crosscheck",
                    },
                    "authorization": {
                        "ref": "auth-001",
                        "digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                    },
                },
                {"op": "set_clock", "at": "2026-10-25T12:03:00.000000Z"},
                {"op": "put_body", "data_utf8": "alpha-body\n", "media_type": "text/plain"},
                {"op": "close"},
            ],
        }

    go_diff = run_driver(go_driver, [make_diff_scenario(go_dir)])
    rs_diff = run_driver(rust_driver, [make_diff_scenario(rs_dir)])
    if go_diff != rs_diff:
        raise SystemExit(
            f"crosscheck: Go and Rust differential script outputs diverged:\n"
            f"  Go:   {go_diff[0]}\n"
            f"  Rust: {rs_diff[0]}"
        )

    def read_bytes(base, rel):
        with open(os.path.join(base, *rel.split("/")), "rb") as f:
            return f.read()

    if read_bytes(go_dir, "profile.json") != read_bytes(rs_dir, "profile.json"):
        raise SystemExit("crosscheck: profile.json differs between Go and Rust")
    if read_bytes(go_dir, "lock") != b"" or read_bytes(rs_dir, "lock") != b"":
        raise SystemExit("crosscheck: pre-created lock file differs or is non-empty")

    go_store = json.loads(read_bytes(go_dir, "STORE").decode("utf-8"))
    rs_store = json.loads(read_bytes(rs_dir, "STORE").decode("utf-8"))
    for k in ("format", "key_generation", "created_at", "profile_digest", "idempotency_window_ms"):
        if go_store.get(k) != rs_store.get(k):
            raise SystemExit(
                f"crosscheck: STORE[{k!r}] differs: Go={go_store.get(k)!r} Rust={rs_store.get(k)!r}"
            )

    def collect_tree(base, sub):
        tree_root = os.path.join(base, *sub.split("/"))
        out = {}
        for dirpath, _, filenames in os.walk(tree_root):
            for fn in sorted(filenames):
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, base).replace("\\", "/")
                with open(full, "rb") as f:
                    out[rel] = f.read()
        return out

    for sub in ("streams", "bodies/sha256", "bodies/incarnation"):
        g_map = collect_tree(go_dir, sub)
        r_map = collect_tree(rs_dir, sub)
        if set(g_map.keys()) != set(r_map.keys()):
            raise SystemExit(
                f"crosscheck: file set under {sub} differs: Go={sorted(g_map)} Rust={sorted(r_map)}"
            )
        for rel in sorted(g_map):
            if g_map[rel] != r_map[rel]:
                raise SystemExit(
                    f"crosscheck: {rel} bytes differ between Go and Rust:\n"
                    f"  Go:   {g_map[rel]!r}\n"
                    f"  Rust: {r_map[rel]!r}"
                )

    def make_cross_mutate_scenario(store_dir):
        return {
            "id": "cross-open-mutate",
            "store_dir": store_dir,
            "steps": [
                {"op": "open", "at": "2026-10-25T12:10:00.000000Z", "pending_body_ttl_ms": 1000},
                {"op": "put_body", "data_utf8": "cross-language-body\n", "media_type": "text/plain"},
                {
                    "op": "remove_body",
                    "digest": "sha256:6b2e50e4d6ee6bf6b3cd7a74d8e778fa548ef9988996ef1639bc1f285aa48225",
                    "length": 11,
                    "complete_incarnation": 2,
                    "reason": "retention",
                    "provenance": {"actor_kind": "process", "actor": "cross-gc"},
                },
                {"op": "close"},
            ],
        }

    def make_cross_verify_scenario(store_dir):
        return {
            "id": "cross-reopen-verify",
            "store_dir": store_dir,
            "steps": [
                {"op": "open", "at": "2026-10-25T12:20:00.000000Z", "pending_body_ttl_ms": 1000},
                {
                    "op": "remove_body",
                    "digest": "sha256:6b2e50e4d6ee6bf6b3cd7a74d8e778fa548ef9988996ef1639bc1f285aa48225",
                    "length": 11,
                    "reason": "retention",
                    "provenance": {"actor_kind": "process", "actor": "cross-gc"},
                },
                {"op": "close"},
            ],
        }

    # Go store -> mutated by Rust -> verified by Go
    cross_go_by_rust = run_driver(rust_driver, [make_cross_mutate_scenario(go_dir)])
    cross_go_reopen = run_driver(go_driver, [make_cross_verify_scenario(go_dir)])

    # Rust store -> mutated by Go -> verified by Rust
    cross_rust_by_go = run_driver(go_driver, [make_cross_mutate_scenario(rs_dir)])
    cross_rust_reopen = run_driver(rust_driver, [make_cross_verify_scenario(rs_dir)])

    if cross_go_by_rust != cross_rust_by_go:
        raise SystemExit("crosscheck: cross-mutation outputs diverged")
    if cross_go_reopen != cross_rust_reopen:
        raise SystemExit("crosscheck: cross-reopen outputs diverged")

    for sub in ("streams", "bodies/sha256", "bodies/incarnation"):
        g_map = collect_tree(go_dir, sub)
        r_map = collect_tree(rs_dir, sub)
        if g_map != r_map:
            raise SystemExit(f"crosscheck: post-cross-mutation {sub} trees diverged")


    # 4. Streams: the same op script on fresh stores gives identical outputs,
    # identical journals and heads/records indexes, and keys indexes that
    # differ only in the per-store keyed MAC. Each side then reads the other's
    # streams without rewriting any index.
    import hashlib

    def jcs(o):
        return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    def digest(o):
        return "sha256:" + hashlib.sha256(jcs(o).encode()).hexdigest()

    BODY_DIG = "sha256:492989c80e0dc0a4fbd5bb5823d942793b1d74527b60fdd0458d8d12526dff1c"
    PROV = {"actor_kind": "process", "actor": "crosscheck"}
    CLS = {"retention": "standard", "sensitivity": "0-public"}

    def rec(stream, rid, rev, payload=None, sup=None, body=False):
        r = {"v": 1, "stream": stream, "record_id": rid, "revision": rev,
             "payload_contract": "contract: example/v0", "provenance": PROV, "classification": CLS}
        if payload is not None:
            r["payload"] = payload
        if sup is not None:
            r["supersedes"] = {"revision": rev - 1, "digest": sup}
        if body:
            r["body"] = {"digest": BODY_DIG, "length": 11, "media_type": "text/plain"}
        return r

    def stream_steps():
        S, Q = "obs.cpu", "obs.single"
        a1 = rec(S, "cpu-0", 1, {"load": 3})
        a2 = rec(S, "cpu-0", 2, {"load": 5}, sup=digest(a1))
        bad = rec(S, "cpu-0", 3, {"load": 9}, sup="sha256:" + "0" * 64)
        b1 = rec(S, "cpu-1", 1, None, body=True)
        q1 = rec(Q, "only", 1, {"x": 1})
        q2 = rec(Q, "only", 2, {"x": 2}, sup=digest(q1))
        nohead = rec(S, "ghost", 2, {"load": 0}, sup="sha256:" + "1" * 64)
        # A zero body length whose exponent is past the cap: a local limit.
        capped = rec(S, "cpu-9", 1, None, body=True)
        capped["body"]["length"] = "@zero-exp-past-cap@"
        t = lambda m, s: {"op": "set_clock", "at": f"2026-10-25T12:{m:02d}:{s:02d}.000000Z"}
        return [
            {"op": "open_stream", "stream": S, "stream_mode": "revisioned"},
            {"op": "open_stream", "stream": Q, "stream_mode": "single_revision"},
            {"op": "open_stream", "stream": S, "stream_mode": "single_revision"},
            {"op": "open_stream", "stream": "bodies", "stream_mode": "revisioned"},
            t(5, 0), {"op": "append", "stream": S, "record": a1, "key": "k-a1"},
            t(5, 1), {"op": "append", "stream": S, "record": a1, "key": "k-a1"},
            t(5, 2), {"op": "append", "stream": S, "record": a2, "key": "k-a1"},
            t(5, 3), {"op": "append", "stream": S, "record": a2, "key": "k-a2"},
            t(5, 4), {"op": "append", "stream": S, "record": bad, "key": "k-bad"},
            t(5, 5), {"op": "append", "stream": S, "record": nohead, "key": "k-ghost"},
            t(5, 6), {"op": "append", "stream": S, "record": b1, "key": "k-b1"},
            t(5, 7), {"op": "append", "stream": Q, "record": q1, "key": "k-q1"},
            t(5, 8), {"op": "append", "stream": Q, "record": q2, "key": "k-q2"},
            {"op": "append", "stream": S, "record": capped, "key": "k-capped"},
            {"op": "head", "stream": S, "record_id": "cpu-0"},
            {"op": "head", "stream": S, "record_id": "nobody"},
            {"op": "revisions", "stream": S, "record_id": "cpu-0"},
            {"op": "revisions", "stream": S, "record_id": "cpu-1"},
            t(5, 9), {"op": "reconcile", "stream": S, "key": "k-a2", "attempted_at": "2026-10-25T12:05:03.000000Z"},
            {"op": "reconcile", "stream": S, "key": "k-never", "attempted_at": "2026-10-25T12:05:03.000000Z"},
            {"op": "release", "stream": S, "purpose": "serve", "closure": "full_content"},
            {"op": "release", "stream": S, "purpose": "export", "closure": "metadata_only"},
            {"op": "release", "stream": Q, "purpose": "reuse", "closure": "full_content"},
            # A served read delivers exactly the pinned revision; an absent
            # pin is not_served.
            {"op": "read_served", "stream": S, "closure": "full_content", "pin": {"stream": S, "record_id": "cpu-0", "revision": 1, "digest": digest(a1)}},
            {"op": "read_served", "stream": S, "closure": "full_content", "pin": {"stream": S, "record_id": "cpu-1", "revision": 1, "digest": digest(b1)}},
            {"op": "read_served", "stream": S, "closure": "metadata_only", "pin": {"stream": S, "record_id": "cpu-1", "revision": 1, "digest": digest(b1)}},
            {"op": "read_served", "stream": S, "closure": "full_content", "no_sink": True, "pin": {"stream": S, "record_id": "cpu-1", "revision": 1, "digest": digest(b1)}},
            {"op": "read_served", "stream": S, "closure": "full_content", "pin": {"stream": S, "record_id": "cpu-0", "revision": 1, "digest": digest(a2)}},
            {"op": "read_served", "stream": S, "closure": "full_content", "pin": {"stream": S, "record_id": "cpu-0", "revision": 0, "digest": digest(a1)}},
        ] + protect_retire_steps(S, Q, a1, a2, t) + [
            t(4, 0), {"op": "append", "stream": S, "record": rec(S, "late", 1, {}), "key": "k-late"},
            {"op": "head", "stream": "never.opened", "record_id": "x"},
        ]

    def prot(stream, key, action, target, at, reason="security_hold", restores=None):
        r = {"v": 1, "stream": stream, "idempotency_key": key, "action": action, "target": target,
             "scope": "record", "reason": reason,
             "evidence": {"ref": "case-1", "digest": "sha256:" + "e" * 64},
             "observed_at": at, "provenance": PROV}
        if restores is not None:
            r["restores"] = restores
        return r

    def protect_retire_steps(S, Q, a1, a2, t):
        pin2 = {"stream": S, "record_id": "cpu-0", "revision": 2, "digest": digest(a2)}
        ghost = {"stream": S, "record_id": "cpu-9", "revision": 1, "digest": "sha256:" + "2" * 64}
        at = lambda m, s: f"2026-10-25T12:{m:02d}:{s:02d}.000000Z"
        hold = prot(S, "k-hold", "tombstone", pin2, at(6, 0))
        return [
            t(6, 0), {"op": "protect", "stream": S, "request": hold},
            t(6, 1), {"op": "protect", "stream": S, "request": hold},
            {"op": "protect", "stream": S, "request": prot(S, "k-hold", "tombstone", pin2, at(6, 1))},
            {"op": "protect", "stream": S, "request": prot(S, "k-hold-ghost", "tombstone", ghost, at(6, 1))},
            {"op": "protect", "stream": S, "request": prot(Q, "k-hold-q", "tombstone", pin2, at(6, 1))},
            {"op": "release", "stream": S, "purpose": "export", "closure": "full_content"},
            # An explicit selection applies to every purpose; a selected held
            # revision is refused for each, beside an eligible pin or alone.
            {"op": "release", "stream": S, "purpose": "export", "closure": "metadata_only", "selection": [pin2]},
            {"op": "release", "stream": S, "purpose": "serve", "closure": "full_content", "selection": [pin2]},
            {"op": "release", "stream": S, "purpose": "reuse", "closure": "metadata_only", "selection": [pin2]},
            # A held revision and an absent pin read the same.
            {"op": "read_served", "stream": S, "closure": "full_content", "pin": pin2},
            {"op": "read_served", "stream": S, "closure": "full_content", "pin": ghost},
            t(6, 2), {"op": "protect", "stream": S, "request": prot(S, "k-rest", "restore", pin2, at(6, 2), reason="hold_released", restores=7)},
            t(6, 3), {"op": "retire", "stream": S, "record_id": "cpu-1", "reason": "withdrawn"},
            t(6, 4), {"op": "retire", "stream": S, "record_id": "cpu-1", "reason": "operator"},
            {"op": "retire", "stream": S, "record_id": "nobody", "reason": "withdrawn"},
            {"op": "retire", "stream": S, "record_id": "cpu-0", "reason": "bogus"},
            {"op": "retire", "stream": S, "record_id": "bad id", "reason": "withdrawn"},
            t(6, 5), {"op": "retire", "stream": S, "record_id": "cpu-0", "reason": "superseded", "key": "k-ret"},
            t(6, 6), {"op": "retire", "stream": S, "record_id": "cpu-0", "reason": "superseded", "key": "k-ret"},
            {"op": "retire", "stream": S, "record_id": "cpu-0", "reason": "superseded", "key": "k-a2"},
            {"op": "retire", "stream": S, "record_id": "ghost", "reason": "retention", "key": "k-ret-ghost"},
            {"op": "retire", "stream": Q, "record_id": "only", "reason": "retention", "key": "k-ret-q"},
            t(6, 7), {"op": "append", "stream": S, "record": rec(S, "cpu-1", 2, {"load": 1}, sup=digest(rec(S, "cpu-1", 1, None, body=True))), "key": "k-b2"},
            # An explicitly empty key is an unkeyed retirement.
            {"op": "retire", "stream": S, "record_id": "nobody", "reason": "withdrawn", "key": "", "retire_with_empty_key": True},
            {"op": "retire", "stream": S, "record_id": "cpu-1", "reason": "withdrawn", "key": "", "retire_with_empty_key": True},
            t(6, 8), {"op": "append", "stream": S, "record": rec(S, "cpu-2", 1, {"load": 2}), "key": "k-c2"},
            t(6, 9), {"op": "retire", "stream": S, "record_id": "cpu-2", "reason": "withdrawn", "key": "", "retire_with_empty_key": True},
            {"op": "head", "stream": S, "record_id": "cpu-0"},
            {"op": "head", "stream": S, "record_id": "cpu-1"},
            {"op": "head", "stream": S, "record_id": "cpu-2"},
            {"op": "revisions", "stream": S, "record_id": "cpu-1"},
            {"op": "reconcile", "stream": S, "key": "k-ret", "attempted_at": at(6, 5)},
            {"op": "release", "stream": S, "purpose": "serve", "closure": "full_content"},
            {"op": "release", "stream": Q, "purpose": "serve", "closure": "metadata_only"},
            # cpu-0 is retired: a selected revision is refused for serve and
            # released for export and reuse.
            {"op": "release", "stream": S, "purpose": "serve", "closure": "metadata_only", "selection": [pin2]},
            {"op": "release", "stream": S, "purpose": "export", "closure": "metadata_only", "selection": [pin2]},
            {"op": "read_served", "stream": S, "closure": "metadata_only", "pin": pin2},
            {"op": "release", "stream": S, "purpose": "reuse", "closure": "full_content", "selection": [pin2]},
        ]

    def scenario(store_dir=None):
        sc = {"id": "stream-differential", "steps": [
            {"op": "init", "at": "2026-10-25T12:00:00.000000Z"},
            {"op": "open", "at": "2026-10-25T12:00:01.000000Z", "pending_body_ttl_ms": 60000},
            {"op": "put_body", "data_utf8": "alpha-body\n", "media_type": "text/plain"},
        ] + stream_steps() + [{"op": "close"}]}
        if store_dir:
            sc["store_dir"] = store_dir
        return sc


    go_sdir = os.path.join(work_dir, "streams-go")
    rs_sdir = os.path.join(work_dir, "streams-rust")
    for d in (go_sdir, rs_sdir):
        os.mkdir(d, 0o700)
        os.chmod(d, 0o700)
    go_stream = run_driver(go_driver, [scenario(go_sdir)])
    rs_stream = run_driver(rust_driver, [scenario(rs_sdir)])
    if go_stream != rs_stream:
        for g_r, r_r in zip(json.loads(go_stream[0])["results"], json.loads(rs_stream[0])["results"]):
            if g_r != r_r:
                raise SystemExit(f"crosscheck: stream step diverged:\n  Go:   {g_r}\n  Rust: {r_r}")
        raise SystemExit("crosscheck: stream scenario outputs diverged")
    stream_rows = json.loads(go_stream[0])["results"]
    seen_stream = {r["data"].get("outcome") for r in stream_rows if r.get("op") == "append" and r.get("ok")}
    for want in ("appended", "revised", "idempotency_conflict", "revision_conflict", "no_head", "mode_violation"):
        if want not in seen_stream:
            raise SystemExit(f"crosscheck: stream scenario did not exercise append outcome {want!r}")
    capped_idx = next(i for i, st in enumerate(scenario()["steps"]) if st.get("key") == "k-capped")
    capped_row = stream_rows[capped_idx]
    if capped_row.get("op") != "append" or capped_row.get("ok") or capped_row.get("error_code") != "schema":
        raise SystemExit(f"crosscheck: record number past the exponent cap not refused as schema: {capped_row}")
    seen_retire = {r["data"].get("outcome") for r in stream_rows if r.get("op") == "retire" and r.get("ok")}
    for want in ("retired", "already_retired", "no_record", "target_not_found", "idempotency_conflict"):
        if want not in seen_retire:
            raise SystemExit(f"crosscheck: stream scenario did not exercise retire outcome {want!r}")
    seen_protect = {r["data"].get("outcome") for r in stream_rows if r.get("op") == "protect" and r.get("ok")}
    for want in ("tombstoned", "untombstoned", "rejected"):
        if want not in seen_protect:
            raise SystemExit(f"crosscheck: stream scenario did not exercise protect outcome {want!r}")
    seen_refusal = {r["data"].get("reason") for r in stream_rows if r.get("op") == "protect" and r.get("ok")}
    for want in ("idempotency_conflict", "target_not_found"):
        if want not in seen_refusal:
            raise SystemExit(f"crosscheck: stream scenario did not exercise protect refusal {want!r}")
    sel_rows = [r for r in stream_rows if r.get("op") == "release" and r.get("ok")]
    sel_outcomes = {(r["data"]["outcome"], r["data"].get("refusal_reason")) for r in sel_rows}
    if ("refused", "protected_use") not in sel_outcomes:
        raise SystemExit("crosscheck: stream scenario did not refuse a selected revision")
    if "retired_record" not in seen_stream:
        raise SystemExit("crosscheck: stream scenario did not append to a retired record")
    if not any(f["kind"] == "body" for r in stream_rows if r.get("op") == "release" for f in r["data"]["frames"]):
        raise SystemExit("crosscheck: stream scenario released no body frame")
    rs_rows = [r for r in stream_rows if r.get("op") == "read_served"]
    rs_outcomes = {r["data"]["outcome"] for r in rs_rows if r.get("ok")}
    for want in ("served", "not_served"):
        if want not in rs_outcomes:
            raise SystemExit(f"crosscheck: stream scenario did not exercise read_served outcome {want!r}")
    if not any(r.get("ok") and any(f["kind"] == "body" for f in r["data"]["frames"]) for r in rs_rows):
        raise SystemExit("crosscheck: read_served delivered no body frame")
    if not any(not r.get("ok") and r.get("error_code") == "schema" for r in rs_rows):
        raise SystemExit("crosscheck: read_served did not reject a malformed pin")
    denied = [json.dumps(r["data"], sort_keys=True) for r in rs_rows if r.get("ok") and r["data"]["outcome"] == "not_served"]
    if len(denied) < 4:
        raise SystemExit("crosscheck: read_served exercised too few denials")

    # keys.idx carries a MAC under each store's own diagnostic key, so its
    # key ids and the content digest over them differ between two stores.
    # The cross-open below proves each side computes the other's MACs: a
    # reader that disagreed would rewrite the writer's keys.idx.
    def mask_keys(raw):
        doc = json.loads(raw)
        doc["content_digest"] = "masked"
        for e in doc["entries"]:
            e["key_id"] = "masked"
        return doc

    g_map = collect_tree(go_sdir, "streams")
    r_map = collect_tree(rs_sdir, "streams")
    if set(g_map) != set(r_map):
        raise SystemExit(f"crosscheck: stream file sets differ: Go={sorted(g_map)} Rust={sorted(r_map)}")
    if not any(rel.endswith("/keys.idx") for rel in g_map):
        raise SystemExit("crosscheck: stream scenario wrote no indexes")
    for rel in sorted(g_map):
        if rel.endswith("/keys.idx"):
            same = mask_keys(g_map[rel]) == mask_keys(r_map[rel])
        else:
            same = g_map[rel] == r_map[rel]
        if not same:
            raise SystemExit(
                f"crosscheck: {rel} differs between Go and Rust:\n  Go:   {g_map[rel]!r}\n  Rust: {r_map[rel]!r}"
            )

    def read_steps(store_dir):
        steps = [{"op": "open", "at": "2026-10-25T12:30:00.000000Z"}]
        for sid, mode in (("obs.cpu", "revisioned"), ("obs.single", "single_revision")):
            steps.append({"op": "open_stream", "stream": sid, "stream_mode": mode})
        steps += [
            {"op": "head", "stream": "obs.cpu", "record_id": "cpu-0"},
            {"op": "revisions", "stream": "obs.cpu", "record_id": "cpu-0"},
            {"op": "release", "stream": "obs.cpu", "purpose": "serve", "closure": "full_content"},
            {"op": "release", "stream": "obs.single", "purpose": "export", "closure": "metadata_only"},
            {"op": "close"},
        ]
        return {"id": "stream-cross-read", "store_dir": store_dir, "steps": steps}

    for writer_dir, reader, label in ((go_sdir, rust_driver, "Rust reading Go"), (rs_sdir, go_driver, "Go reading Rust")):
        before = collect_tree(writer_dir, "streams")
        own = go_driver if reader == rust_driver else rust_driver
        want = run_driver(own, [read_steps(writer_dir)])
        got = run_driver(reader, [read_steps(writer_dir)])
        if want != got:
            raise SystemExit(f"crosscheck: {label} streams diverged:\n  writer: {want[0]}\n  reader: {got[0]}")
        if collect_tree(writer_dir, "streams") != before:
            raise SystemExit(f"crosscheck: {label} rewrote stream files on a read")

    # 4b. OpenExisting / OpenExistingStream differential parity across missing,
    # empty, half-initialized (non-empty without STORE), and populated stores.
    for lang, drv in (("Go", go_driver), ("Rust", rust_driver)):
        ex_root = os.path.join(work_dir, f"open-existing-{lang}")
        os.mkdir(ex_root, 0o700)
        os.chmod(ex_root, 0o700)
        empty_sub = os.path.join(ex_root, "empty")
        os.mkdir(empty_sub, 0o700)
        os.chmod(empty_sub, 0o700)
        half_sub = os.path.join(ex_root, "half")
        os.mkdir(half_sub, 0o700)
        os.chmod(half_sub, 0o700)
        with open(os.path.join(half_sub, "attempt.key"), "wb") as hf:
            hf.write(b"\x00" * 32)
        os.chmod(os.path.join(half_sub, "attempt.key"), 0o600)
        live_sub = os.path.join(ex_root, "live")
        os.mkdir(live_sub, 0o700)
        os.chmod(live_sub, 0o700)

    def make_open_existing_scenario(ex_root):
        return {
            "id": "open-existing-differential",
            "store_dir": ex_root,
            "steps": [
                {"op": "open_existing", "subdir": "missing"},
                {"op": "open_existing", "subdir": "empty"},
                {"op": "open_existing", "subdir": "half"},
                {"op": "init", "subdir": "live", "at": "2026-10-25T12:00:00.000000Z"},
                {"op": "open_existing", "subdir": "live", "at": "2026-10-25T12:00:01.000000Z"},
                {"op": "open_existing_stream", "stream": "obs.absent", "stream_mode": "single_revision"},
                {"op": "open_existing_stream", "stream": "bodies", "stream_mode": "single_revision"},
                {"op": "open_stream", "stream": "obs.present", "stream_mode": "single_revision"},
                {"op": "open_existing_stream", "stream": "obs.present", "stream_mode": "single_revision"},
                {"op": "open_existing_stream", "stream": "obs.present", "stream_mode": "revisioned"},
                {"op": "close"},
            ],
        }

    go_ex = run_driver(go_driver, [make_open_existing_scenario(os.path.join(work_dir, "open-existing-Go"))])
    rs_ex = run_driver(rust_driver, [make_open_existing_scenario(os.path.join(work_dir, "open-existing-Rust"))])
    if go_ex != rs_ex:
        raise SystemExit(
            f"crosscheck: OpenExisting differential outputs diverged:\n  Go:   {go_ex[0]}\n  Rust: {rs_ex[0]}"
        )
    ex_res = json.loads(go_ex[0])["results"]
    want_codes = ["store_not_found", "store_not_found", "store_invalid", None, None, "stream_not_found", "schema", None, None, "schema", None]
    got_codes = [None if r["ok"] else r.get("error_code") for r in ex_res]
    if got_codes != want_codes:
        raise SystemExit(f"crosscheck: unexpected OpenExisting codes: got={got_codes} want={want_codes}")

    # 5. Producer instants: the shared vectors plus single-character edits of
    # each accepted spelling give the same verdict and the same bytes from both
    # implementations.
    with open(os.path.join(root, "testdata", "producer-instant.json"), encoding="utf-8") as f:
        pvec = json.load(f)
    inputs = [c["input"] for c in pvec["spellings"]]
    alphabet = "0123456789TZtz.,:+- \u00e9"
    for c in pvec["spellings"]:
        if c.get("refused"):
            continue
        s = c["input"]
        for i in range(len(s) + 1):
            inputs.append(s[:i] + s[i + 1:])
            for ch in alphabet:
                inputs.append(s[:i] + ch + s[i + 1:])
                inputs.append(s[:i] + ch + s[i:])
    inputs = sorted(set(inputs))
    pscen = {"id": "producer-instant", "steps": [{"op": "normalize_producer_instant", "input": s} for s in inputs]}
    go_p = json.loads(run_driver(go_driver, [pscen])[0])["results"]
    rs_p = json.loads(run_driver(rust_driver, [pscen])[0])["results"]
    for s, g_r, r_r in zip(inputs, go_p, rs_p):
        if g_r != r_r:
            raise SystemExit(f"crosscheck: producer instant {s!r} diverged:\n  Go:   {g_r}\n  Rust: {r_r}")
    want = {c["input"]: c.get("canonical") for c in pvec["spellings"]}
    for s, g_r in zip(inputs, go_p):
        if s in want and (g_r.get("formatted") if g_r.get("ok") else None) != want[s]:
            raise SystemExit(f"crosscheck: producer instant {s!r} = {g_r}, vectors want {want[s]!r}")
    accepted = sum(1 for r in go_p if r.get("ok"))
    if accepted < 10 or accepted == len(inputs):
        raise SystemExit(f"crosscheck: producer instant inputs not discriminating ({accepted}/{len(inputs)} accepted)")

    # 6. Continuations, detached seals, multi-hop compaction, predecessor
    # reclamation, storage usage, and bidirectional zero-rewrite cross-open.
    go_cdir = os.path.join(work_dir, "c-go")
    rs_cdir = os.path.join(work_dir, "c-rs")
    for d in (go_cdir, rs_cdir):
        os.mkdir(d, 0o700)
        os.chmod(d, 0o700)

    OP_PROV = {"actor_kind": "human", "actor": "ops-crosscheck", "tool": "cli"}
    OP_AUTH = {"ref": "ticket-compact-1", "digest": "sha256:" + "a" * 64}
    KEEP_BYTES = b"keep-body-1"
    DROP_BYTES = b"drop-body-1"
    KEEP_DIG = "sha256:" + hashlib.sha256(KEEP_BYTES).hexdigest()
    DROP_DIG = "sha256:" + hashlib.sha256(DROP_BYTES).hexdigest()

    def crec(stream, rid, rev, body_dig=None, body_len=0, payload=None):
        r = {
            "v": 1,
            "stream": stream,
            "record_id": rid,
            "revision": rev,
            "payload_contract": "contract: example/v0",
            "provenance": PROV,
            "classification": CLS,
        }
        if body_dig is not None:
            r["body"] = {"digest": body_dig, "length": body_len, "media_type": "text/plain"}
        else:
            r["payload"] = payload
        return r

    r1_keep = crec("s.1", "r-keep", 1, body_dig=KEEP_DIG, body_len=len(KEEP_BYTES))
    r1_drop = crec("s.1", "r-drop", 1, body_dig=DROP_DIG, body_len=len(DROP_BYTES))
    r2_keep = crec("s.2", "r-keep", 1, body_dig=KEEP_DIG, body_len=len(KEEP_BYTES))
    r3_keep = crec("s.3", "r-keep", 1, body_dig=KEEP_DIG, body_len=len(KEEP_BYTES))
    r4_keep = crec("s.4", "r-keep", 1, body_dig=KEEP_DIG, body_len=len(KEEP_BYTES))

    p1_keep = {"stream": "s.1", "record_id": "r-keep", "revision": 1, "digest": digest(r1_keep)}
    p2_keep = {"stream": "s.2", "record_id": "r-keep", "revision": 1, "digest": digest(r2_keep)}
    p3_keep = {"stream": "s.3", "record_id": "r-keep", "revision": 1, "digest": digest(r3_keep)}
    p4_keep = {"stream": "s.4", "record_id": "r-keep", "revision": 1, "digest": digest(r4_keep)}

    def compact_phase1(store_dir):
        t = [0]
        def tick():
            t[0] += 1
            return {"op": "set_clock", "at": f"2026-10-25T13:00:{t[0]:02d}.000000Z"}
        return {
            "id": "compact-phase1",
            "store_dir": store_dir,
            "steps": [
                {"op": "init", "at": "2026-10-25T13:00:00.000000Z"},
                {"op": "open", "at": "2026-10-25T13:00:00.000000Z", "pending_body_ttl_ms": 1000},
                {"op": "put_body", "data_utf8": KEEP_BYTES.decode(), "media_type": "text/plain"},
                {"op": "put_body", "data_utf8": DROP_BYTES.decode(), "media_type": "text/plain"},
                {"op": "open_stream", "stream": "s.1", "stream_mode": "revisioned"},
                tick(),
                {"op": "append", "stream": "s.1", "key": "k-1", "record": r1_keep},
                tick(),
                {"op": "append", "stream": "s.1", "key": "k-2", "record": r1_drop},
                tick(),
                {"op": "retire", "stream": "s.1", "record_id": "r-drop", "reason": "retention"},
                tick(),
                {"op": "seal_stream", "stream": "s.1", "provenance": OP_PROV, "authorization": OP_AUTH, "pending_obligations": ["ob-1"]},
                {"op": "seal_stream", "stream": "s.1", "provenance": OP_PROV, "authorization": OP_AUTH},
                {"op": "seal_stream", "stream": "s.1", "provenance": OP_PROV, "authorization": OP_AUTH},
                {"op": "verify_stream_seal", "stream": "s.1"},
                tick(),
                {
                    "op": "seal_and_compact_stream",
                    "source_stream": "s.1",
                    "destination_stream": "s.2",
                    "stream_mode": "revisioned",
                    "records": [{"record": r2_keep, "source_pin": p1_keep, "idempotency_key": "imp-1"}],
                    "provenance": OP_PROV,
                    "authorization": OP_AUTH,
                    "note": "compact-1-to-2",
                    "reclaim_predecessor": True,
                    "archive_subdir": "cold-archive",
                },
                {
                    "op": "seal_and_compact_stream",
                    "source_stream": "s.1",
                    "destination_stream": "s.2",
                    "stream_mode": "revisioned",
                    "records": [{"record": r2_keep, "source_pin": p1_keep, "idempotency_key": "imp-1"}],
                    "provenance": OP_PROV,
                    "authorization": OP_AUTH,
                    "note": "compact-1-to-2",
                    "reclaim_predecessor": True,
                    "archive_subdir": "cold-archive",
                },
                tick(),
                {
                    "op": "remove_body",
                    "digest": KEEP_DIG,
                    "length": len(KEEP_BYTES),
                    "reason": "retention",
                    "provenance": OP_PROV,
                },
                tick(),
                {
                    "op": "remove_body",
                    "digest": DROP_DIG,
                    "length": len(DROP_BYTES),
                    "reason": "retention",
                    "provenance": OP_PROV,
                },
                tick(),
                {
                    "op": "seal_and_compact_stream",
                    "source_stream": "s.2",
                    "destination_stream": "s.3",
                    "stream_mode": "revisioned",
                    "records": [{"record": r3_keep, "source_pin": p2_keep, "idempotency_key": "imp-2"}],
                    "provenance": OP_PROV,
                    "authorization": OP_AUTH,
                    "note": "compact-2-to-3",
                    "reclaim_predecessor": True,
                },
                tick(),
                {"op": "seal_stream", "stream": "s.3", "provenance": OP_PROV, "authorization": OP_AUTH},
                {"op": "close"},
            ],
        }

    def mask_store_specific(obj):
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                if k in ("store", "seal_digest", "source_seal_digest", "mac"):
                    out[k] = "masked"
                else:
                    out[k] = mask_store_specific(v)
            return out
        if isinstance(obj, list):
            return [mask_store_specific(x) for x in obj]
        return obj

    go_c1_raw = run_driver(go_driver, [compact_phase1(go_cdir)])[0]
    rs_c1_raw = run_driver(rust_driver, [compact_phase1(rs_cdir)])[0]
    go_c1 = json.loads(go_c1_raw)
    rs_c1 = json.loads(rs_c1_raw)
    if mask_store_specific(go_c1) != mask_store_specific(rs_c1):
        for g_r, r_r in zip(go_c1["results"], rs_c1["results"]):
            if mask_store_specific(g_r) != mask_store_specific(r_r):
                raise SystemExit(f"crosscheck: compaction phase1 diverged:\n  Go:   {g_r}\n  Rust: {r_r}")
        raise SystemExit("crosscheck: compaction phase1 diverged")

    # Extract s.3 seal cut info (identical cut_seq & cut_digest across Go and Rust)
    # to drive manual continuation open + establish_restrictions + reclaim_sealed_ancestor.
    s3_seal = go_c1["results"][-2]["data"]["seal"]
    s3_continues = {
        "capability": "contract: durable-record/v1",
        "stream": "s.3",
        "cut_seq": s3_seal["cut_seq"],
        "cut_digest": s3_seal["cut_digest"],
    }

    def compact_phase2(store_dir):
        return {
            "id": "compact-phase2",
            "store_dir": store_dir,
            "steps": [
                {"op": "open", "at": "2026-10-25T13:05:00.000000Z"},
                {"op": "open_stream", "stream": "s.4", "stream_mode": "revisioned", "continues": s3_continues},
                {"op": "set_clock", "at": "2026-10-25T13:05:01.000000Z"},
                {
                    "op": "append",
                    "stream": "s.4",
                    "key": "k-imp-4",
                    "record": r4_keep,
                    "imported_from": {"capability": "contract: durable-record/v1", "pin": p3_keep},
                },
                {"op": "release", "stream": "s.4", "purpose": "serve", "closure": "full_content"},
                {"op": "continuation_state", "stream": "s.4"},
                {"op": "close"},
            ],
        }

    go_c2 = json.loads(run_driver(go_driver, [compact_phase2(go_cdir)])[0])
    rs_c2 = json.loads(run_driver(rust_driver, [compact_phase2(rs_cdir)])[0])
    if mask_store_specific(go_c2) != mask_store_specific(rs_c2):
        raise SystemExit(f"crosscheck: compaction phase2 diverged:\n  Go:   {go_c2}\n  Rust: {rs_c2}")
    if go_c2["results"][4]["data"].get("refusal_reason") != "restrictions_pending":
        raise SystemExit(f"crosscheck: expected restrictions_pending before review, got {go_c2['results'][4]}")

    cs4 = go_c2["results"][5]["data"]
    def compact_phase3(store_dir):
        return {
            "id": "compact-phase3",
            "store_dir": store_dir,
            "steps": [
                {"op": "open", "at": "2026-10-25T13:06:00.000000Z"},
                {"op": "open_existing_stream", "stream": "s.4", "stream_mode": "revisioned", "continues": s3_continues},
                {
                    "op": "establish_restrictions",
                    "stream": "s.4",
                    "source_cut_seq": s3_seal["cut_seq"],
                    "source_cut_digest": s3_seal["cut_digest"],
                    "source_state_digest": cs4["source_state_digest"],
                    "destination_cut_seq": cs4["destination_cut_seq"],
                    "destination_applied_state_digest": cs4["destination_applied_state_digest"],
                    "provenance": OP_PROV,
                    "authorization": OP_AUTH,
                    "note": "manual-review-4",
                },
                {
                    "op": "reclaim_sealed_ancestor",
                    "predecessor_stream": "s.3",
                    "successor_stream": "s.4",
                },
                {"op": "continuation_state", "stream": "s.4"},
                {"op": "head", "stream": "s.4", "record_id": "r-keep"},
                {"op": "revisions", "stream": "s.4", "record_id": "r-keep"},
                {"op": "resolve_source_pin", "stream": "s.4", "pin": p1_keep},
                {"op": "resolve_source_pin", "stream": "s.4", "pin": p2_keep},
                {"op": "resolve_source_pin", "stream": "s.4", "pin": p3_keep},
                {"op": "release", "stream": "s.4", "purpose": "serve", "closure": "full_content"},
                {"op": "stream_storage_usage", "stream": "s.4"},
                {"op": "store_storage_usage"},
                {"op": "close"},
            ],
        }

    go_c3 = json.loads(run_driver(go_driver, [compact_phase3(go_cdir)])[0])
    rs_c3 = json.loads(run_driver(rust_driver, [compact_phase3(rs_cdir)])[0])
    if mask_store_specific(go_c3) != mask_store_specific(rs_c3):
        for g_r, r_r in zip(go_c3["results"], rs_c3["results"]):
            if mask_store_specific(g_r) != mask_store_specific(r_r):
                raise SystemExit(f"crosscheck: compaction phase3 diverged:\n  Go:   {g_r}\n  Rust: {r_r}")
        raise SystemExit("crosscheck: compaction phase3 diverged")

    if go_c3["results"][7]["data"] != {"found": True, "pin": p4_keep}:
        raise SystemExit(f"crosscheck: 3-hop resolve_source_pin failed: {go_c3['results'][7]}")

    # Byte-for-byte file comparison across streams/ (masking only per-store keys/MACs/store_id).
    def mask_reclaimed(raw):
        doc = mask_store_specific(json.loads(raw))
        for k in ("archived_journal_path", "archived_seal_path"):
            if k in doc:
                doc[k] = os.path.basename(doc[k])
        return doc

    gc_map = collect_tree(go_cdir, "streams")
    rc_map = collect_tree(rs_cdir, "streams")
    if set(gc_map) != set(rc_map):
        raise SystemExit(f"crosscheck: compaction stream file sets differ: Go={sorted(gc_map)} Rust={sorted(rc_map)}")
    for rel in sorted(gc_map):
        if rel.endswith("/keys.idx"):
            same = mask_keys(gc_map[rel]) == mask_keys(rc_map[rel])
        elif rel.endswith("/stream-seal.json"):
            same = mask_store_specific(json.loads(gc_map[rel])) == mask_store_specific(json.loads(rc_map[rel]))
        elif rel.endswith("/reclaimed.json"):
            same = mask_reclaimed(gc_map[rel]) == mask_reclaimed(rc_map[rel])
        else:
            same = gc_map[rel] == rc_map[rel]
        if not same:
            raise SystemExit(f"crosscheck: compaction file {rel} differs:\n  Go:   {gc_map[rel]!r}\n  Rust: {rc_map[rel]!r}")

    # Bidirectional zero-rewrite Go<->Rust cross-open on the 3-hop reclaimed store:
    # proves both sides verify each other's stream-seal.json, reclaimed.json MAC,
    # transitive pin mappings, storage usage, and keys.idx without rewriting a byte.
    def compact_cross_read(store_dir):
        return {
            "id": "compact-cross-read",
            "store_dir": store_dir,
            "steps": [
                {"op": "open", "at": "2026-10-25T13:10:00.000000Z"},
                {"op": "verify_stream_seal", "stream": "s.1"},
                {"op": "verify_stream_seal", "stream": "s.2"},
                {"op": "verify_stream_seal", "stream": "s.3"},
                {"op": "open_existing_stream", "stream": "s.4", "stream_mode": "revisioned", "continues": s3_continues},
                {"op": "continuation_state", "stream": "s.4"},
                {"op": "head", "stream": "s.4", "record_id": "r-keep"},
                {"op": "revisions", "stream": "s.4", "record_id": "r-keep"},
                {"op": "resolve_source_pin", "stream": "s.4", "pin": p1_keep},
                {"op": "resolve_source_pin", "stream": "s.4", "pin": p2_keep},
                {"op": "resolve_source_pin", "stream": "s.4", "pin": p3_keep},
                {"op": "release", "stream": "s.4", "purpose": "serve", "closure": "full_content"},
                {"op": "stream_storage_usage", "stream": "s.4"},
                {"op": "store_storage_usage"},
                {
                    "op": "remove_body",
                    "digest": KEEP_DIG,
                    "length": len(KEEP_BYTES),
                    "reason": "retention",
                    "provenance": OP_PROV,
                },
                {"op": "close"},
            ],
        }

    for writer_dir, reader, label in ((go_cdir, rust_driver, "Rust reading Go"), (rs_cdir, go_driver, "Go reading Rust")):
        before = collect_tree(writer_dir, "streams")
        own = go_driver if reader == rust_driver else rust_driver
        want_out = run_driver(own, [compact_cross_read(writer_dir)])
        got_out = run_driver(reader, [compact_cross_read(writer_dir)])
        if want_out != got_out:
            raise SystemExit(f"crosscheck: {label} compaction cross-read diverged:\n  writer: {want_out[0]}\n  reader: {got_out[0]}")
        if collect_tree(writer_dir, "streams") != before:
            raise SystemExit(f"crosscheck: {label} rewrote compaction stream files on a read")

    # 7. Read-only / snapshot / ListStreams differential parity + bidirectional
    # zero-rewrite Go<->Rust OpenReadOnly & OpenSnapshot cross-open.
    def ro_cross_read(store_dir, open_op):
        return {
            "id": f"ro-cross-read-{open_op}",
            "store_dir": store_dir,
            "steps": [
                {"op": open_op},
                {"op": "ro_list_streams"},
                {"op": "ro_verify_stream_seal", "stream": "s.1"},
                {"op": "ro_verify_stream_seal", "stream": "s.2"},
                {"op": "ro_verify_stream_seal", "stream": "s.3"},
                {"op": "ro_open_existing_stream", "stream": "no.such.stream"},
                {"op": "ro_open_existing_stream", "stream": "bodies"},
                {"op": "ro_open_existing_stream", "stream": "s.1"},
                {"op": "ro_open_existing_stream", "stream": "s.4"},
                {"op": "ro_continuation_state", "stream": "s.4"},
                {"op": "ro_head", "stream": "s.4", "record_id": "r-keep"},
                {"op": "ro_revisions", "stream": "s.4", "record_id": "r-keep"},
                {"op": "ro_resolve_source_pin", "stream": "s.4", "pin": p1_keep},
                {"op": "ro_resolve_source_pin", "stream": "s.4", "pin": p2_keep},
                {"op": "ro_resolve_source_pin", "stream": "s.4", "pin": p3_keep},
                {"op": "ro_release", "stream": "s.4", "purpose": "serve", "closure": "full_content"},
                {"op": "ro_read_served", "stream": "s.4", "pin": p4_keep, "closure": "full_content"},
                {"op": "ro_stream_storage_usage", "stream": "s.4"},
                {"op": "ro_store_storage_usage"},
                {"op": "ro_close"},
                {"op": "ro_list_streams"},
            ],
        }

    # Remove derived indexes on a copy to also prove OpenReadOnly/OpenSnapshot
    # never recreate missing indexes and work cleanly without writes.
    for writer_dir, reader, label in ((go_cdir, rust_driver, "Rust reading Go"), (rs_cdir, go_driver, "Go reading Rust")):
        before_streams = collect_tree(writer_dir, "streams")
        own = go_driver if reader == rust_driver else rust_driver
        want_ro = run_driver(own, [ro_cross_read(writer_dir, "open_read_only")])
        got_ro = run_driver(reader, [ro_cross_read(writer_dir, "open_read_only")])
        if want_ro != got_ro:
            raise SystemExit(f"crosscheck: {label} OpenReadOnly cross-read diverged:\n  writer: {want_ro[0]}\n  reader: {got_ro[0]}")
        if collect_tree(writer_dir, "streams") != before_streams:
            raise SystemExit(f"crosscheck: {label} OpenReadOnly modified stream files")

        ro_rows = json.loads(got_ro[0])["results"]
        listed = [s["id"] for s in ro_rows[1]["data"]["streams"]]
        if listed != ["s.1", "s.2", "s.3", "s.4"]:
            raise SystemExit(f"crosscheck: {label} unexpected ro_list_streams: {listed}")
        if [ro_rows[5].get("error_code"), ro_rows[6].get("error_code"), ro_rows[7].get("error_code"), ro_rows[-1].get("error_code")] != [
            "stream_not_found", "schema", "stream_sealed", "closed"
        ]:
            raise SystemExit(f"crosscheck: {label} unexpected OpenReadOnly error codes: {ro_rows}")

    # Missing-lock refusal for OpenReadOnly vs lockless success for OpenSnapshot
    # (plus zero-write index verification on a lockless snapshot copy).
    snap_copy = os.path.join(work_dir, "ro-snap-copy")
    shutil.copytree(go_cdir, snap_copy)
    for root_d, dirnames, filenames in os.walk(snap_copy):
        os.chmod(root_d, 0o700)
        for fn in filenames:
            os.chmod(os.path.join(root_d, fn), 0o600)
    os.remove(os.path.join(snap_copy, "lock"))
    for root_d, _, filenames in os.walk(os.path.join(snap_copy, "streams")):
        for fn in filenames:
            if fn.endswith(".idx"):
                os.remove(os.path.join(root_d, fn))

    snap_before = collect_tree(snap_copy, "streams")
    missing_lock_scen = {
        "id": "ro-missing-lock",
        "store_dir": snap_copy,
        "steps": [{"op": "open_read_only"}],
    }
    go_ml = run_driver(go_driver, [missing_lock_scen])
    rs_ml = run_driver(rust_driver, [missing_lock_scen])
    if go_ml != rs_ml:
        raise SystemExit(f"crosscheck: missing-lock OpenReadOnly diverged:\n  Go:   {go_ml[0]}\n  Rust: {rs_ml[0]}")
    ml_row = json.loads(go_ml[0])["results"][0]
    if ml_row.get("ok") or ml_row.get("error_code") != "io_error" or ml_row.get("indeterminate") is not False:
        raise SystemExit(f"crosscheck: unexpected missing-lock OpenReadOnly result: {ml_row}")
    if os.path.exists(os.path.join(snap_copy, "lock")):
        raise SystemExit("crosscheck: OpenReadOnly created missing lock file")

    go_snap = run_driver(go_driver, [ro_cross_read(snap_copy, "open_snapshot")])
    rs_snap = run_driver(rust_driver, [ro_cross_read(snap_copy, "open_snapshot")])
    if go_snap != rs_snap:
        raise SystemExit(f"crosscheck: OpenSnapshot diverged:\n  Go:   {go_snap[0]}\n  Rust: {rs_snap[0]}")
    if collect_tree(snap_copy, "streams") != snap_before or os.path.exists(os.path.join(snap_copy, "lock")):
        raise SystemExit("crosscheck: OpenSnapshot wrote to snapshot directory")

    # 8. OpenOrInit / open_or_init differential parity, programmatic Invariant (a)
    # distinction (incomplete_init vs directory_not_empty), Invariant (b) option
    # mismatch, missing parent (open/not_found), and Go<->Rust cross-open.
    ooi_parent = os.path.join(work_dir, "ooi-parent")
    os.mkdir(ooi_parent, 0o755)
    ooi_go_leaf = os.path.join(ooi_parent, "store-go")
    ooi_rs_leaf = os.path.join(ooi_parent, "store-rs")

    def ooi_create_and_reopen(leaf_dir):
        return {
            "id": "ooi-create-reopen",
            "store_dir": leaf_dir,
            "steps": [
                {
                    "op": "open_or_init",
                    "at": "2026-10-25T14:00:00.000000Z",
                    "window_ms": 120000,
                    "body_removal_stream": "custom-bodies",
                },
                {"op": "close"},
                # Reopen with unset creation options -> accepts persisted values, initialized_by_open=false.
                {"op": "open_or_init", "at": "2026-10-25T14:01:00.000000Z"},
                {"op": "close"},
                # Reopen with identical explicit options -> ok, initialized_by_open=false.
                {
                    "op": "open_or_init",
                    "at": "2026-10-25T14:02:00.000000Z",
                    "window_ms": 120000,
                    "body_removal_stream": "custom-bodies",
                },
                {"op": "close"},
                # Mismatched IdempotencyWindow -> determinate store_invalid (option_mismatch).
                {
                    "op": "open_or_init",
                    "at": "2026-10-25T14:03:00.000000Z",
                    "window_ms": 60000,
                },
                # Mismatched BodyRemovalStream -> determinate store_invalid (option_mismatch).
                {
                    "op": "open_or_init",
                    "at": "2026-10-25T14:03:00.000000Z",
                    "body_removal_stream": "other-bodies",
                },
                # Both mismatched -> IdempotencyWindow reported first in both languages.
                {
                    "op": "open_or_init",
                    "at": "2026-10-25T14:03:00.000000Z",
                    "window_ms": 60000,
                    "body_removal_stream": "other-bodies",
                },
            ],
        }

    go_ooi = run_driver(go_driver, [ooi_create_and_reopen(ooi_go_leaf)])
    rs_ooi = run_driver(rust_driver, [ooi_create_and_reopen(ooi_rs_leaf)])
    if go_ooi != rs_ooi:
        raise SystemExit(
            f"crosscheck: OpenOrInit create/reopen/mismatch diverged:\n  Go:   {go_ooi[0]}\n  Rust: {rs_ooi[0]}"
        )
    ooi_rows = json.loads(go_ooi[0])["results"]
    if (
        not ooi_rows[0]["data"]["initialized_by_open"]
        or ooi_rows[2]["data"]["initialized_by_open"]
        or ooi_rows[4]["data"]["initialized_by_open"]
        or (ooi_rows[6].get("error_code"), ooi_rows[6].get("reason"), ooi_rows[6].get("state"))
        != ("store_invalid", "option_mismatch", "idempotency window mismatch")
        or (ooi_rows[7].get("error_code"), ooi_rows[7].get("reason"), ooi_rows[7].get("state"))
        != ("store_invalid", "option_mismatch", "body_removal_stream mismatch")
        or (ooi_rows[8].get("error_code"), ooi_rows[8].get("reason"), ooi_rows[8].get("state"))
        != ("store_invalid", "option_mismatch", "idempotency window mismatch")
    ):
        raise SystemExit(f"crosscheck: unexpected OpenOrInit create/reopen results: {ooi_rows}")

    if read_bytes(ooi_go_leaf, "profile.json") != read_bytes(ooi_rs_leaf, "profile.json"):
        raise SystemExit("crosscheck: OpenOrInit profile.json differs between Go and Rust")

    # Bidirectional cross-open: Rust opens Go's OpenOrInit store and vice versa.
    cross_ooi_steps = [
        {"op": "open_or_init", "at": "2026-10-25T14:05:00.000000Z", "window_ms": 120000, "body_removal_stream": "custom-bodies"},
        {"op": "close"},
        {"op": "open_or_init", "at": "2026-10-25T14:05:00.000000Z", "window_ms": 99999},
    ]
    rs_on_go_ooi = run_driver(rust_driver, [{"id": "ooi-cross", "store_dir": ooi_go_leaf, "steps": cross_ooi_steps}])
    go_on_rs_ooi = run_driver(go_driver, [{"id": "ooi-cross", "store_dir": ooi_rs_leaf, "steps": cross_ooi_steps}])
    if rs_on_go_ooi != go_on_rs_ooi:
        raise SystemExit(
            f"crosscheck: OpenOrInit bidirectional cross-open diverged:\n  Rust-on-Go: {rs_on_go_ooi[0]}\n  Go-on-Rust: {go_on_rs_ooi[0]}"
        )
    if json.loads(rs_on_go_ooi[0])["results"][0]["data"]["initialized_by_open"]:
        raise SystemExit("crosscheck: OpenOrInit cross-open falsely reported initialized_by_open=true")

    # Programmatic Invariant (a) distinction, missing parent, and non-empty lock refusal.
    incomplete_dir = os.path.join(ooi_parent, "incomplete")
    os.mkdir(incomplete_dir, 0o700)
    with open(os.path.join(incomplete_dir, "attempt.key"), "wb") as f:
        f.write(b"\x00" * 32)
    os.chmod(os.path.join(incomplete_dir, "attempt.key"), 0o600)

    foreign_dir = os.path.join(ooi_parent, "foreign")
    os.mkdir(foreign_dir, 0o700)
    with open(os.path.join(foreign_dir, "notes.txt"), "wb") as f:
        f.write(b"keep-me\n")
    os.chmod(os.path.join(foreign_dir, "notes.txt"), 0o600)

    nonempty_lock_dir = os.path.join(ooi_parent, "nonempty-lock")
    os.mkdir(nonempty_lock_dir, 0o700)
    with open(os.path.join(nonempty_lock_dir, "lock"), "wb") as f:
        f.write(b"pid=12345\n")
    os.chmod(os.path.join(nonempty_lock_dir, "lock"), 0o600)

    ooi_refusal_scen = {
        "id": "ooi-refusals",
        "store_dir": ooi_parent,
        "steps": [
            {"op": "open_or_init", "subdir": "incomplete"},
            {"op": "open_or_init", "subdir": "foreign"},
            {"op": "open_or_init", "subdir": "nonempty-lock"},
            {"op": "open_or_init", "subdir": "missing-parent/leaf"},
            {"op": "open_or_init", "subdir": "sub/../leaf"},
        ],
    }
    go_ref = run_driver(go_driver, [ooi_refusal_scen])
    rs_ref = run_driver(rust_driver, [ooi_refusal_scen])
    if go_ref != rs_ref:
        raise SystemExit(
            f"crosscheck: OpenOrInit refusal parity diverged:\n  Go:   {go_ref[0]}\n  Rust: {rs_ref[0]}"
        )
    ref_rows = json.loads(go_ref[0])["results"]
    want_ref = [
        ("store_invalid", "incomplete_init"),
        ("store_invalid", "directory_not_empty"),
        ("store_invalid", "directory_not_empty"),
        ("io_error", "open/not_found"),
        ("store_invalid", None),
    ]
    got_ref = [(r.get("error_code"), r.get("reason")) for r in ref_rows]
    if got_ref != want_ref:
        raise SystemExit(f"crosscheck: OpenOrInit refusal codes/reasons mismatch: got={got_ref} want={want_ref}")
    if os.path.exists(os.path.join(foreign_dir, "lock")):
        raise SystemExit("crosscheck: OpenOrInit created stray lock file in foreign directory")
    if read_bytes(nonempty_lock_dir, "lock") != b"pid=12345\n":
        raise SystemExit("crosscheck: OpenOrInit modified non-empty lock file")

    # 9. StreamPrefix / CurrentPrefix / VerifyPrefix / VerifyStreamPrefix:
    #    - Strict "v": 1 JSON parser differential parity (positive + negative)
    #    - Bidirectional Go <-> Rust OpenSnapshot publication proof (N extended,
    #      M exact, wrong digest, wrong identity, short N-era copy for M, zero writes)
    #    - Cross-language reclaimed-stream ("recorded_seal": exact, extended,
    #      reclaimed_unavailable, digest_mismatch, beyond_tip) parity
    valid_dig = "sha256:" + ("a" * 64)
    sample_store = "b" * 32
    prefix_json_scen = {
        "id": "prefix-json-parity",
        "store_dir": os.path.join(work_dir, "prefix-json-unused"),
        "steps": [
            {
                "op": "parse_stream_prefix_json",
                "input": f'{{"v":1,"store":"{sample_store}","capability":"contract: durable-record/v1","stream":"pub.ledger","cut_seq":7,"cut_digest":"{valid_dig}"}}',
            },
            {"op": "parse_stream_prefix_json", "input": ""},
            {
                "op": "parse_stream_prefix_json",
                "input": f'{{"store":"{sample_store}","capability":"contract: durable-record/v1","stream":"pub.ledger","cut_seq":7,"cut_digest":"{valid_dig}"}}',
            },
            {
                "op": "parse_stream_prefix_json",
                "input": f'{{"v":2,"store":"{sample_store}","capability":"contract: durable-record/v1","stream":"pub.ledger","cut_seq":7,"cut_digest":"{valid_dig}"}}',
            },
            {
                "op": "parse_stream_prefix_json",
                "input": f'{{"v":1.0,"store":"{sample_store}","capability":"contract: durable-record/v1","stream":"pub.ledger","cut_seq":7,"cut_digest":"{valid_dig}"}}',
            },
            {
                "op": "parse_stream_prefix_json",
                "input": f'{{"v":1,"store":"{sample_store}","capability":"contract: durable-record/v1","stream":"pub.ledger","cut_seq":7,"cut_digest":"{valid_dig}","extra":1}}',
            },
            {
                "op": "parse_stream_prefix_json",
                "input": f'{{"v":1,"v":1,"store":"{sample_store}","capability":"contract: durable-record/v1","stream":"pub.ledger","cut_seq":7,"cut_digest":"{valid_dig}"}}',
            },
            {
                "op": "parse_stream_prefix_json",
                "input": f'{{"v":1,"store":"{sample_store}","capability":"contract: durable-record/v1","stream":"pub.ledger","cut_seq":0,"cut_digest":"{valid_dig}"}}',
            },
            {
                "op": "parse_stream_prefix_json",
                "input": f'{{"v":1,"store":"{sample_store}","capability":"contract: durable-record/v1","stream":"pub.ledger","cut_seq":9007199254740992,"cut_digest":"{valid_dig}"}}',
            },
            {
                "op": "parse_stream_prefix_json",
                "input": f'{{"v":1,"store":"{sample_store}","capability":"durable-record/v1","stream":"pub.ledger","cut_seq":1,"cut_digest":"{valid_dig}"}}',
            },
        ],
    }
    go_pj = run_driver(go_driver, [prefix_json_scen])
    rs_pj = run_driver(rust_driver, [prefix_json_scen])
    if go_pj != rs_pj:
        raise SystemExit(
            f"crosscheck: StreamPrefix JSON parser parity diverged:\n  Go:   {go_pj[0]}\n  Rust: {rs_pj[0]}"
        )

    def copy_quiescent_without_lock(src_dir, dst_dir):
        shutil.copytree(src_dir, dst_dir)
        lock_p = os.path.join(dst_dir, "lock")
        if os.path.exists(lock_p):
            os.remove(lock_p)
        for dirpath, dirnames, filenames in os.walk(dst_dir):
            os.chmod(dirpath, 0o700)
            for fn in filenames:
                os.chmod(os.path.join(dirpath, fn), 0o600)

    def run_cross_lang_prefix_proof(label, writer_bin, verifier_bin):
        live_dir = os.path.join(work_dir, f"prefix-{label}-live")
        copy_n_dir = os.path.join(work_dir, f"prefix-{label}-copy-n")
        copy_m_dir = os.path.join(work_dir, f"prefix-{label}-copy-m")
        other_dir = os.path.join(work_dir, f"prefix-{label}-other")

        rec_z1 = {
            "v": 1,
            "stream": "pub.ledger",
            "record_id": "rec-z",
            "revision": 1,
            "payload_contract": "contract: test/v1",
            "provenance": {"actor_kind": "process", "actor": "crosscheck"},
            "classification": {"retention": "standard", "sensitivity": "0-public"},
            "payload": {"v": "z1"},
        }
        rec_a1 = {
            "v": 1,
            "stream": "pub.ledger",
            "record_id": "rec-a",
            "revision": 1,
            "payload_contract": "contract: test/v1",
            "provenance": {"actor_kind": "process", "actor": "crosscheck"},
            "classification": {"retention": "standard", "sensitivity": "0-public"},
            "payload": {"v": "a1"},
        }
        phase1 = {
            "id": f"prefix-{label}-phase1",
            "store_dir": live_dir,
            "steps": [
                {"op": "open_or_init", "at": "2026-10-25T15:00:00.000000Z"},
                {"op": "open_stream", "stream": "pub.ledger", "stream_mode": "revisioned"},
                {"op": "append", "stream": "pub.ledger", "key": "kz1", "record": rec_z1},
                {"op": "append", "stream": "pub.ledger", "key": "ka1", "record": rec_a1},
                {"op": "current_prefix", "stream": "pub.ledger"},
                {"op": "close"},
            ],
        }
        r1 = json.loads(run_driver(writer_bin, [phase1])[0])["results"]
        pin_z1 = r1[2]["data"]["pin"]
        pin_a1 = r1[3]["data"]["pin"]
        prefix_n = r1[4]["data"]["prefix"]
        prefix_n_json = r1[4]["data"]["prefix_json"]

        copy_quiescent_without_lock(live_dir, copy_n_dir)

        rec_z2 = {
            "v": 1,
            "stream": "pub.ledger",
            "record_id": "rec-z",
            "revision": 2,
            "supersedes": {"revision": 1, "digest": pin_z1["digest"]},
            "payload_contract": "contract: test/v1",
            "provenance": {"actor_kind": "process", "actor": "crosscheck"},
            "classification": {"retention": "standard", "sensitivity": "0-public"},
            "payload": {"v": "z2"},
        }
        hold_a1 = {
            "v": 1,
            "stream": "pub.ledger",
            "idempotency_key": "hold-a1",
            "action": "tombstone",
            "target": pin_a1,
            "scope": "record",
            "reason": "security_hold",
            "evidence": {"ref": "auth:1", "digest": "sha256:" + ("1" * 64)},
            "observed_at": "2026-10-25T15:00:00.000000Z",
            "provenance": {"actor_kind": "human", "actor": "auditor"},
        }
        phase2 = {
            "id": f"prefix-{label}-phase2",
            "store_dir": live_dir,
            "steps": [
                {"op": "open_existing", "at": "2026-10-25T15:01:00.000000Z"},
                {"op": "open_existing_stream", "stream": "pub.ledger", "stream_mode": "revisioned"},
                {"op": "append", "stream": "pub.ledger", "key": "kz2", "record": rec_z2},
                {"op": "protect", "stream": "pub.ledger", "request": hold_a1},
                {"op": "current_prefix", "stream": "pub.ledger"},
                {"op": "close"},
            ],
        }
        r2 = json.loads(run_driver(writer_bin, [phase2])[0])["results"]
        prefix_m = r2[4]["data"]["prefix"]
        prefix_m_json = r2[4]["data"]["prefix_json"]

        copy_quiescent_without_lock(live_dir, copy_m_dir)
        m_before = collect_tree(copy_m_dir, "streams")

        wrong_dig = dict(prefix_n, cut_digest="sha256:" + ("c" * 64))
        wrong_cap = dict(prefix_m, capability="contract: durable-record/v0")
        wrong_stream = dict(prefix_m, stream="other.stream")
        bad_zero = dict(prefix_m, cut_seq=0)

        verify_m_scen = {
            "id": f"prefix-{label}-verify-m",
            "store_dir": copy_m_dir,
            "steps": [
                {"op": "open_snapshot", "at": "2026-10-25T15:02:00.000000Z"},
                {"op": "ro_open_existing_stream", "stream": "pub.ledger"},
                {"op": "ro_current_prefix", "stream": "pub.ledger"},
                {"op": "ro_verify_prefix", "stream": "pub.ledger", "prefix_json": prefix_n_json},
                {"op": "ro_verify_prefix", "stream": "pub.ledger", "prefix_json": prefix_m_json},
                {"op": "ro_verify_prefix", "stream": "pub.ledger", "prefix": wrong_dig},
                {"op": "ro_verify_prefix", "stream": "pub.ledger", "prefix": wrong_cap},
                {"op": "ro_verify_prefix", "stream": "pub.ledger", "prefix": wrong_stream},
                {"op": "ro_verify_prefix", "stream": "pub.ledger", "prefix": bad_zero},
                {"op": "ro_verify_stream_prefix", "prefix_json": prefix_n_json},
                {"op": "ro_verify_stream_prefix", "prefix": wrong_stream},
                {"op": "ro_close"},
            ],
        }
        vm_go = run_driver(go_driver, [verify_m_scen])
        vm_rs = run_driver(rust_driver, [verify_m_scen])
        if vm_go != vm_rs:
            raise SystemExit(
                f"crosscheck: prefix verify-m ({label}) diverged:\n  Go:   {vm_go[0]}\n  Rust: {vm_rs[0]}"
            )
        vm = json.loads(run_driver(verifier_bin, [verify_m_scen])[0])["results"]
        if (
            vm[2]["data"]["prefix"] != prefix_m
            or vm[2]["data"]["prefix_json"] != prefix_m_json
            or (vm[3]["data"]["outcome"], vm[3]["data"]["basis"], vm[3]["data"]["observed"])
            != ("extended", "recomputed", prefix_m)
            or (vm[4]["data"]["outcome"], vm[4]["data"]["basis"], vm[4]["data"]["observed"])
            != ("exact", "recomputed", prefix_m)
            or vm[5]["data"]["outcome"] != "digest_mismatch"
            or vm[6]["data"]["outcome"] != "identity_mismatch"
            or "observed" in vm[6]["data"]
            or vm[7]["data"]["outcome"] != "identity_mismatch"
            or "observed" in vm[7]["data"]
            or vm[8].get("error_code") != "schema"
            or vm[9]["data"]["outcome"] != "extended"
            or vm[10].get("error_code") != "stream_not_found"
        ):
            raise SystemExit(f"crosscheck: unexpected verify-m ({label}) results: {vm}")
        if collect_tree(copy_m_dir, "streams") != m_before or os.path.exists(os.path.join(copy_m_dir, "lock")):
            raise SystemExit(f"crosscheck: snapshot prefix verification ({label}) mutated directory")

        # Verify against earlier N-era copy -> beyond_tip with observed=prefix_n.
        verify_n_scen = {
            "id": f"prefix-{label}-verify-n",
            "store_dir": copy_n_dir,
            "steps": [
                {"op": "open_snapshot", "at": "2026-10-25T15:03:00.000000Z"},
                {"op": "ro_verify_stream_prefix", "prefix_json": prefix_m_json},
                {"op": "ro_close"},
            ],
        }
        vn_out = json.loads(run_driver(verifier_bin, [verify_n_scen])[0])["results"]
        if (
            vn_out[1]["data"]["outcome"] != "beyond_tip"
            or vn_out[1]["data"]["observed"] != prefix_n
        ):
            raise SystemExit(f"crosscheck: unexpected verify-n ({label}) results: {vn_out}")

        # Verify against another store -> identity_mismatch (observed omitted), not stream_not_found.
        other_scen = {
            "id": f"prefix-{label}-other-store",
            "store_dir": other_dir,
            "steps": [
                {"op": "open_or_init", "at": "2026-10-25T15:04:00.000000Z"},
                {"op": "verify_stream_prefix", "prefix_json": prefix_m_json},
                {"op": "close"},
            ],
        }
        vo_out = json.loads(run_driver(verifier_bin, [other_scen])[0])["results"]
        if vo_out[1]["data"]["outcome"] != "identity_mismatch" or "observed" in vo_out[1]["data"]:
            raise SystemExit(f"crosscheck: unexpected other-store ({label}) results: {vo_out}")

        # Reclaimed stream & multi-entry group cross-language verification:
        # write a 2-entry atomic group (seq 3..4, group=3, group_size=2) onto
        # reclaim.src so live verify exercises "incomplete_group" at seq=3 and
        # post-reclamation verify exercises "reclaimed_unavailable" at seq=3.
        rec_src1 = {
            "v": 1,
            "stream": "reclaim.src",
            "record_id": "item-1",
            "revision": 1,
            "payload_contract": "contract: test/v1",
            "provenance": {"actor_kind": "process", "actor": "crosscheck"},
            "classification": {"retention": "standard", "sensitivity": "0-public"},
            "payload": {"v": "one"},
        }
        rec_src2 = dict(rec_src1, record_id="item-2", payload={"v": "two"})
        rec_src3 = dict(rec_src1, record_id="item-3", payload={"v": "three"})
        rec_dst1 = dict(rec_src1, stream="reclaim.dst")
        rec_dst2 = dict(rec_src2, stream="reclaim.dst")
        rec_dst3 = dict(rec_src3, stream="reclaim.dst")
        reclaim_setup = {
            "id": f"prefix-{label}-reclaim-setup",
            "store_dir": live_dir,
            "steps": [
                {"op": "open_existing", "at": "2026-10-25T15:05:00.000000Z"},
                {"op": "open_stream", "stream": "reclaim.src", "stream_mode": "revisioned"},
                {"op": "current_prefix", "stream": "reclaim.src"},
                {"op": "append", "stream": "reclaim.src", "key": "rs-1", "record": rec_src1},
                {"op": "current_prefix", "stream": "reclaim.src"},
                {"op": "close"},
            ],
        }
        rs_res = json.loads(run_driver(writer_bin, [reclaim_setup])[0])["results"]
        p_src_1_json = rs_res[2]["data"]["prefix_json"]
        pin_src_1 = rs_res[3]["data"]["pin"]
        p_src_2 = rs_res[4]["data"]["prefix"]
        p_src_2_json = rs_res[4]["data"]["prefix_json"]

        # Append a valid 2-entry atomic group (seq 3 and seq 4, group=3, group_size=2).
        reclaim_hash = hashlib.sha256(b"reclaim.src").hexdigest()[:32]
        reclaim_jpath = os.path.join(live_dir, "streams", reclaim_hash, "journal.ndjson")
        dig_src2 = digest(rec_src2)
        dig_src3 = digest(rec_src3)
        pin_src_2 = {"stream": "reclaim.src", "record_id": "item-2", "revision": 1, "digest": dig_src2}
        pin_src_3 = {"stream": "reclaim.src", "record_id": "item-3", "revision": 1, "digest": dig_src3}
        entry3 = jcs(
            {
                "v": 1,
                "seq": 3,
                "group": 3,
                "group_size": 2,
                "stream": "reclaim.src",
                "type": "appended",
                "at": "2026-10-25T15:05:10.000000Z",
                "record": rec_src2,
                "digest": dig_src2,
                "idempotency_key": "rs-2",
            }
        )
        entry4 = jcs(
            {
                "v": 1,
                "seq": 4,
                "group": 3,
                "group_size": 2,
                "stream": "reclaim.src",
                "type": "appended",
                "at": "2026-10-25T15:05:10.000000Z",
                "record": rec_src3,
                "digest": dig_src3,
                "idempotency_key": "rs-3",
            }
        )
        with open(reclaim_jpath, "ab") as jf:
            jf.write((entry3 + "\n" + entry4 + "\n").encode("utf-8"))
        os.chmod(reclaim_jpath, 0o600)

        live_midgroup_scen = {
            "id": f"prefix-{label}-live-midgroup",
            "store_dir": live_dir,
            "steps": [
                {"op": "open_read_only", "at": "2026-10-25T15:05:30.000000Z"},
                {"op": "ro_open_existing_stream", "stream": "reclaim.src"},
                {"op": "ro_current_prefix", "stream": "reclaim.src"},
                {"op": "ro_verify_prefix", "stream": "reclaim.src", "prefix": dict(p_src_2, cut_seq=3)},
                {"op": "ro_close"},
            ],
        }
        lmg_go = run_driver(go_driver, [live_midgroup_scen])
        lmg_rs = run_driver(rust_driver, [live_midgroup_scen])
        if lmg_go != lmg_rs:
            raise SystemExit(
                f"crosscheck: live mid-group verify ({label}) diverged:\n  Go:   {lmg_go[0]}\n  Rust: {lmg_rs[0]}"
            )
        lmg_res = json.loads(run_driver(verifier_bin, [live_midgroup_scen])[0])["results"]
        p_src_4 = lmg_res[2]["data"]["prefix"]
        p_src_4_json = lmg_res[2]["data"]["prefix_json"]
        if (
            lmg_res[3]["data"]["outcome"],
            lmg_res[3]["data"]["basis"],
            lmg_res[3]["data"]["observed"],
        ) != ("incomplete_group", "recomputed", p_src_4):
            raise SystemExit(f"crosscheck: unexpected live mid-group results ({label}): {lmg_res}")

        reclaim_exec = {
            "id": f"prefix-{label}-reclaim-exec",
            "store_dir": live_dir,
            "steps": [
                {"op": "open_existing", "at": "2026-10-25T15:06:00.000000Z"},
                {
                    "op": "seal_and_compact_stream",
                    "source_stream": "reclaim.src",
                    "destination_stream": "reclaim.dst",
                    "stream_mode": "revisioned",
                    "records": [
                        {
                            "source_pin": pin_src_1,
                            "record": rec_dst1,
                            "idempotency_key": "rd-1",
                        },
                        {
                            "source_pin": pin_src_2,
                            "record": rec_dst2,
                            "idempotency_key": "rd-2",
                        },
                        {
                            "source_pin": pin_src_3,
                            "record": rec_dst3,
                            "idempotency_key": "rd-3",
                        },
                    ],
                    "provenance": {"actor_kind": "human", "actor": "reviewer"},
                    "authorization": {"ref": "auth:1", "digest": "sha256:" + ("2" * 64)},
                    "reclaim_predecessor": True,
                },
                {"op": "close"},
            ],
        }
        rc_res = json.loads(run_driver(writer_bin, [reclaim_exec])[0])["results"]
        if rc_res[1]["data"]["outcome"] != "compacted":
            raise SystemExit(f"crosscheck: reclaim setup failed ({label}): {rc_res}")

        reclaim_verify = {
            "id": f"prefix-{label}-reclaim-verify",
            "store_dir": live_dir,
            "steps": [
                {"op": "open_read_only", "at": "2026-10-25T15:07:00.000000Z"},
                {"op": "ro_verify_stream_prefix", "prefix_json": p_src_4_json},
                {"op": "ro_verify_stream_prefix", "prefix_json": p_src_2_json},
                {"op": "ro_verify_stream_prefix", "prefix_json": p_src_1_json},
                {
                    "op": "ro_verify_stream_prefix",
                    "prefix": dict(p_src_2, cut_seq=3),
                },
                {
                    "op": "ro_verify_stream_prefix",
                    "prefix": dict(p_src_4, cut_digest="sha256:" + ("d" * 64)),
                },
                {
                    "op": "ro_verify_stream_prefix",
                    "prefix": dict(p_src_4, cut_seq=5),
                },
                {"op": "ro_close"},
            ],
        }
        rv_go = run_driver(go_driver, [reclaim_verify])
        rv_rs = run_driver(rust_driver, [reclaim_verify])
        if rv_go != rv_rs:
            raise SystemExit(
                f"crosscheck: reclaimed prefix verify ({label}) diverged:\n  Go:   {rv_go[0]}\n  Rust: {rv_rs[0]}"
            )
        rv_out = json.loads(run_driver(verifier_bin, [reclaim_verify])[0])["results"]
        if (
            (rv_out[1]["data"]["outcome"], rv_out[1]["data"]["basis"], rv_out[1]["data"]["sealed_final"])
            != ("exact", "recorded_seal", p_src_4)
            or "observed" in rv_out[1]["data"]
            or (rv_out[2]["data"]["outcome"], rv_out[2]["data"]["basis"]) != ("extended", "recorded_seal")
            or (rv_out[3]["data"]["outcome"], rv_out[3]["data"]["basis"]) != ("extended", "recorded_seal")
            or (rv_out[4]["data"]["outcome"], rv_out[4]["data"]["basis"], rv_out[4]["data"]["sealed_final"])
            != ("reclaimed_unavailable", "recorded_seal", p_src_4)
            or "observed" in rv_out[4]["data"]
            or (rv_out[5]["data"]["outcome"], rv_out[5]["data"]["basis"]) != ("digest_mismatch", "recorded_seal")
            or (rv_out[6]["data"]["outcome"], rv_out[6]["data"]["basis"]) != ("beyond_tip", "recorded_seal")
        ):
            raise SystemExit(f"crosscheck: unexpected reclaimed prefix results ({label}): {rv_out}")

    run_cross_lang_prefix_proof("go-to-rust", go_driver, rust_driver)
    run_cross_lang_prefix_proof("rust-to-go", rust_driver, go_driver)

    # 10. ReadPage / PageEntryKind / PageLimits differential parity & cross-language
    #     cursor persistence:
    #     - Default-limit (64 groups / 1024 entries / 1 MiB) page split boundary parity
    #       over a >70-group stream covering content, deduplicated, conflicted,
    #       tombstoned, untombstoned, retired, and multi-entry atomic groups
    #     - Cross-language ("v": 1 StreamPrefix JSON) cursor persistence & resume
    #       across concurrent appends (OpenReadOnly + zero-mutation OpenSnapshot)
    #     - Typed PageLimitExceeded, PrefixMismatch, and Schema refusal parity
    def run_cross_lang_cursor_proof(label, writer_bin, resumer_bin):
        cdir = os.path.join(work_dir, f"cursor-{label}-live")
        csnap = os.path.join(work_dir, f"cursor-{label}-snap")
        cother = os.path.join(work_dir, f"cursor-{label}-other")

        def mk_rec(rid, rev=1, sup=None, val="v1"):
            r = {
                "v": 1,
                "stream": "cursor.feed",
                "record_id": rid,
                "revision": rev,
                "payload_contract": "contract: test/v1",
                "provenance": {"actor_kind": "process", "actor": "crosscheck"},
                "classification": {"retention": "standard", "sensitivity": "0-public"},
                "payload": {"v": val},
            }
            if sup is not None:
                r["supersedes"] = {"revision": sup["revision"], "digest": sup["digest"]}
            return r

        # Build 70 initial groups:
        # seq=1 stream_opened
        # seq=2 rec-z r1, seq=3 rec-a r1, seq=4 rec-a r1 deduplicated,
        # seq=5..68 (64 appends item-000..item-063) -> 68 groups so far.
        init_steps = [
            {"op": "open_or_init", "at": "2026-10-25T16:00:00.000000Z"},
            {"op": "open_stream", "stream": "cursor.feed", "stream_mode": "revisioned"},
            {"op": "append", "stream": "cursor.feed", "key": "kz1", "record": mk_rec("rec-z", 1, val="z1")},
            {"op": "append", "stream": "cursor.feed", "key": "ka1", "record": mk_rec("rec-a", 1, val="a1")},
            {"op": "append", "stream": "cursor.feed", "key": "ka1", "record": mk_rec("rec-a", 1, val="a1")},
        ]
        for idx in range(64):
            rid = f"item-{idx:03d}"
            init_steps.append({"op": "append", "stream": "cursor.feed", "key": f"ki-{idx:03d}", "record": mk_rec(rid, 1, val=f"n{idx}")})
        init_steps += [
            {"op": "current_prefix", "stream": "cursor.feed"},
            {"op": "close"},
        ]
        init_out = json.loads(run_driver(writer_bin, [{"id": f"cursor-{label}-init", "store_dir": cdir, "steps": init_steps}])[0])["results"]
        pin_z1 = init_out[2]["data"]["pin"]
        pin_a1 = init_out[3]["data"]["pin"]

        # Add revision (seq=69), conflict (seq=70), tombstone (seq=71), restore (seq=72), retire (seq=73).
        rec_z2 = mk_rec("rec-z", 2, sup=pin_z1, val="z2")
        rec_z2_stale = mk_rec("rec-z", 2, sup=pin_z1, val="z2-stale")
        hold_a1 = {
            "v": 1,
            "stream": "cursor.feed",
            "idempotency_key": "hold-a1",
            "action": "tombstone",
            "target": pin_a1,
            "scope": "record",
            "reason": "security_hold",
            "evidence": {"ref": "auth:cursor", "digest": "sha256:" + ("4" * 64)},
            "observed_at": "2026-10-25T16:00:00.000000Z",
            "provenance": {"actor_kind": "human", "actor": "auditor"},
        }
        restore_a1 = {
            "v": 1,
            "stream": "cursor.feed",
            "idempotency_key": "restore-a1",
            "action": "restore",
            "target": pin_a1,
            "scope": "record",
            "restores": 71,
            "reason": "hold_released",
            "evidence": {"ref": "auth:cursor", "digest": "sha256:" + ("4" * 64)},
            "observed_at": "2026-10-25T16:00:00.000000Z",
            "provenance": {"actor_kind": "human", "actor": "auditor"},
        }
        ctrl_steps = [
            {"op": "open_existing", "at": "2026-10-25T16:01:00.000000Z"},
            {"op": "open_existing_stream", "stream": "cursor.feed", "stream_mode": "revisioned"},
            {"op": "append", "stream": "cursor.feed", "key": "kz2", "record": rec_z2},
            {"op": "append", "stream": "cursor.feed", "key": "kz2-conflict", "record": rec_z2_stale},
            {"op": "protect", "stream": "cursor.feed", "request": hold_a1},
            {"op": "protect", "stream": "cursor.feed", "request": restore_a1},
            {"op": "retire", "stream": "cursor.feed", "record_id": "rec-a", "reason": "superseded"},
            {"op": "current_prefix", "stream": "cursor.feed"},
            {"op": "close"},
        ]
        ctrl_out = json.loads(run_driver(writer_bin, [{"id": f"cursor-{label}-ctrl", "store_dir": cdir, "steps": ctrl_steps}])[0])["results"]
        if ctrl_out[-2]["data"]["prefix"]["cut_seq"] != 73:
            raise SystemExit(f"crosscheck: cursor setup expected cut_seq=73 ({label}): {ctrl_out[-2]}")

        # Append a 2-entry atomic group (seq=74..75, group=74, group_size=2) -> 74 total groups, cut_seq=75!
        feed_hash = hashlib.sha256(b"cursor.feed").hexdigest()[:32]
        feed_jpath = os.path.join(cdir, "streams", feed_hash, "journal.ndjson")
        rec_g1 = mk_rec("grp-1", 1, val="g1" + ("x" * 80))
        rec_g2 = mk_rec("grp-2", 1, val="g2" + ("y" * 80))
        dig_g1 = digest(rec_g1)
        dig_g2 = digest(rec_g2)
        ge1 = jcs(
            {
                "v": 1,
                "seq": 74,
                "group": 74,
                "group_size": 2,
                "stream": "cursor.feed",
                "type": "appended",
                "at": "2026-10-25T16:01:30.000000Z",
                "record": rec_g1,
                "digest": dig_g1,
                "idempotency_key": "kg-1",
            }
        )
        ge2 = jcs(
            {
                "v": 1,
                "seq": 75,
                "group": 74,
                "group_size": 2,
                "stream": "cursor.feed",
                "type": "appended",
                "at": "2026-10-25T16:01:30.000000Z",
                "record": rec_g2,
                "digest": dig_g2,
                "idempotency_key": "kg-2",
            }
        )
        with open(feed_jpath, "ab") as jf:
            jf.write((ge1 + "\n" + ge2 + "\n").encode("utf-8"))
        os.chmod(feed_jpath, 0o600)
        want_grp74_bytes = len(ge1.encode("utf-8")) + len(ge2.encode("utf-8"))

        # A. Default-limit page split boundary parity: Go and Rust must emit
        # identical 64-group page 1 and 10-group page 2 (including the 2-entry group 74..75).
        p1_default_scen = {
            "id": f"cursor-{label}-default-p1",
            "store_dir": cdir,
            "steps": [
                {"op": "open_read_only", "at": "2026-10-25T16:02:00.000000Z"},
                {"op": "ro_open_existing_stream", "stream": "cursor.feed"},
                {"op": "ro_read_page", "stream": "cursor.feed"},
                {"op": "ro_close"},
            ],
        }
        dp1_go = run_driver(go_driver, [p1_default_scen])
        dp1_rs = run_driver(rust_driver, [p1_default_scen])
        if dp1_go != dp1_rs:
            raise SystemExit(
                f"crosscheck: default-limit page 1 ({label}) diverged:\n  Go:   {dp1_go[0]}\n  Rust: {dp1_rs[0]}"
            )
        dp1_data = json.loads(dp1_go[0])["results"][2]["data"]
        if (
            dp1_data["at_bound"]
            or len(dp1_data["groups"]) != 64
            or dp1_data["next_after"]["cut_seq"] != 64
            or dp1_data["through"]["cut_seq"] != 75
            or dp1_data["applied_limits"] != {"max_groups": 64, "max_entries": 1024, "max_bytes": 1048576}
        ):
            raise SystemExit(f"crosscheck: unexpected default page 1 ({label}): {dp1_data}")

        p2_default_scen = {
            "id": f"cursor-{label}-default-p2",
            "store_dir": cdir,
            "steps": [
                {"op": "open_read_only", "at": "2026-10-25T16:02:01.000000Z"},
                {"op": "ro_open_existing_stream", "stream": "cursor.feed"},
                {
                    "op": "ro_read_page",
                    "stream": "cursor.feed",
                    "after_prefix_json": dp1_data["next_after_json"],
                    "through_prefix_json": dp1_data["through_json"],
                },
                {
                    "op": "ro_read_page",
                    "stream": "cursor.feed",
                    "after_prefix_json": dp1_data["through_json"],
                    "through_prefix_json": dp1_data["through_json"],
                },
                {"op": "ro_close"},
            ],
        }
        dp2_go = run_driver(go_driver, [p2_default_scen])
        dp2_rs = run_driver(rust_driver, [p2_default_scen])
        if dp2_go != dp2_rs:
            raise SystemExit(
                f"crosscheck: default-limit page 2/3 ({label}) diverged:\n  Go:   {dp2_go[0]}\n  Rust: {dp2_rs[0]}"
            )
        dp2_rows = json.loads(dp2_go[0])["results"]
        dp2_data = dp2_rows[2]["data"]
        dp3_data = dp2_rows[3]["data"]
        if (
            not dp2_data["at_bound"]
            or len(dp2_data["groups"]) != 10
            or dp2_data["groups"][-1]["group_seq"] != 74
            or dp2_data["groups"][-1]["group_size"] != 2
            or dp2_data["groups"][-1]["end_seq"] != 75
            or dp2_data["groups"][-1]["canonical_bytes"] != want_grp74_bytes
            or not dp3_data["at_bound"]
            or dp3_data["groups"] != []
        ):
            raise SystemExit(f"crosscheck: unexpected default page 2/3 ({label}): {dp2_rows}")

        # Verify all expected PageEntryKind strings and Pin privacy across page 1 + page 2.
        all_entries = [e for g in (dp1_data["groups"] + dp2_data["groups"]) for e in g["entries"]]
        seen_kinds = {e["kind"] for e in all_entries}
        want_kinds = {
            "stream_opened",
            "appended",
            "revised",
            "deduplicated",
            "conflicted",
            "tombstoned",
            "untombstoned",
            "retired",
        }
        if seen_kinds != want_kinds:
            raise SystemExit(f"crosscheck: cursor kinds ({label}) got={seen_kinds} want={want_kinds}")
        for e in all_entries:
            if e["kind"] in ("appended", "revised"):
                if "pin" not in e:
                    raise SystemExit(f"crosscheck: content entry missing pin ({label}): {e}")
            elif "pin" in e:
                raise SystemExit(f"crosscheck: non-content entry leaked pin ({label}): {e}")

        # B. Cross-language cursor persistence & resume across concurrent appends:
        #    writer_bin captures page 1 (max_groups=73, stopping right before 2-entry group 74..75),
        #    then writer_bin appends seq=76 ("tail-1"), and resumer_bin resumes from writer_bin's
        #    persisted next_after_json + through_json, tests oversized refusal on group 74..75,
        #    completes through N=75, and tails (75, nil] -> M=76!
        pre_tail_scen = {
            "id": f"cursor-{label}-pre-tail",
            "store_dir": cdir,
            "steps": [
                {"op": "open_read_only", "at": "2026-10-25T16:03:00.000000Z"},
                {"op": "ro_open_existing_stream", "stream": "cursor.feed"},
                {"op": "ro_read_page", "stream": "cursor.feed", "max_groups": 73},
                {"op": "ro_close"},
            ],
        }
        pt_data = json.loads(run_driver(writer_bin, [pre_tail_scen])[0])["results"][2]["data"]
        saved_after_73 = pt_data["next_after_json"]
        saved_through_75 = pt_data["through_json"]
        saved_through_obj = pt_data["through"]

        tail_write_scen = {
            "id": f"cursor-{label}-tail-write",
            "store_dir": cdir,
            "steps": [
                {"op": "open_existing", "at": "2026-10-25T16:04:00.000000Z"},
                {"op": "open_existing_stream", "stream": "cursor.feed", "stream_mode": "revisioned"},
                {"op": "append", "stream": "cursor.feed", "key": "ktail-1", "record": mk_rec("tail-1", 1, val="t1")},
                {"op": "close"},
            ],
        }
        run_driver(writer_bin, [tail_write_scen])

        copy_quiescent_without_lock(cdir, csnap)
        snap_before = collect_tree(csnap, "streams")

        mid_prefix = dict(saved_through_obj, cut_seq=74)
        bad_dig_prefix = dict(saved_through_obj, cut_digest="sha256:" + ("e" * 64))
        beyond_prefix = dict(saved_through_obj, cut_seq=99)
        wrong_store_prefix = dict(saved_through_obj, store="f" * 32)

        resume_and_refusals_scen = {
            "id": f"cursor-{label}-resume-and-refusals",
            "store_dir": csnap,
            "steps": [
                {"op": "open_snapshot", "at": "2026-10-25T16:05:00.000000Z"},
                {"op": "ro_open_existing_stream", "stream": "cursor.feed"},
                # 2: oversized first group (max_entries=1 on 2-entry group 74..75)
                {
                    "op": "ro_read_page",
                    "stream": "cursor.feed",
                    "after_prefix_json": saved_after_73,
                    "through_prefix_json": saved_through_75,
                    "max_entries": 1,
                },
                # 3: oversized first group by 1 byte short of canonical bytes
                {
                    "op": "ro_read_page",
                    "stream": "cursor.feed",
                    "after_prefix_json": saved_after_73,
                    "through_prefix_json": saved_through_75,
                    "max_bytes": want_grp74_bytes - 1,
                },
                # 4: exact byte budget succeeds and finishes bounded traversal at cut_seq=75 (ignoring seq=76!)
                {
                    "op": "ro_read_page",
                    "stream": "cursor.feed",
                    "after_prefix_json": saved_after_73,
                    "through_prefix_json": saved_through_75,
                    "max_bytes": want_grp74_bytes,
                },
                # 5: tail poll from saved_through_75 with through omitted -> delivers seq=76!
                {
                    "op": "ro_read_page",
                    "stream": "cursor.feed",
                    "after_prefix_json": saved_through_75,
                },
                # 6..9: prefix_mismatch refusals (incomplete_group, digest_mismatch, beyond_tip, identity_mismatch)
                {"op": "ro_read_page", "stream": "cursor.feed", "after_prefix": mid_prefix},
                {"op": "ro_read_page", "stream": "cursor.feed", "after_prefix": bad_dig_prefix},
                {"op": "ro_read_page", "stream": "cursor.feed", "through_prefix": beyond_prefix},
                {"op": "ro_read_page", "stream": "cursor.feed", "after_prefix": wrong_store_prefix},
                # 10..12: schema refusals (malformed JSON, ceiling exceeded, after > through)
                {"op": "ro_read_page", "stream": "cursor.feed", "after_prefix_json": '{"v":2}'},
                {"op": "ro_read_page", "stream": "cursor.feed", "max_bytes": (64 << 20) + 1},
                {
                    "op": "ro_read_page",
                    "stream": "cursor.feed",
                    "after_prefix_json": saved_through_75,
                    "through_prefix_json": saved_after_73,
                },
                {"op": "ro_close"},
            ],
        }
        rr_go = run_driver(go_driver, [resume_and_refusals_scen])
        rr_rs = run_driver(rust_driver, [resume_and_refusals_scen])
        if rr_go != rr_rs:
            raise SystemExit(
                f"crosscheck: cursor resume & refusals ({label}) diverged:\n  Go:   {rr_go[0]}\n  Rust: {rr_rs[0]}"
            )
        rr = json.loads(run_driver(resumer_bin, [resume_and_refusals_scen])[0])["results"]
        want_ple_reason = f"74:2:{want_grp74_bytes}"
        if (
            (rr[2].get("error_code"), rr[2].get("reason")) != ("page_limit_exceeded", want_ple_reason)
            or (rr[3].get("error_code"), rr[3].get("reason")) != ("page_limit_exceeded", want_ple_reason)
            or not rr[4]["data"]["at_bound"]
            or rr[4]["data"]["next_after"]["cut_seq"] != 75
            or not rr[5]["data"]["at_bound"]
            or len(rr[5]["data"]["groups"]) != 1
            or rr[5]["data"]["groups"][0]["group_seq"] != 76
            or (rr[6].get("error_code"), rr[6].get("reason")) != ("prefix_mismatch", "after:incomplete_group")
            or (rr[7].get("error_code"), rr[7].get("reason")) != ("prefix_mismatch", "after:digest_mismatch")
            or (rr[8].get("error_code"), rr[8].get("reason")) != ("prefix_mismatch", "through:beyond_tip")
            or (rr[9].get("error_code"), rr[9].get("reason")) != ("prefix_mismatch", "after:identity_mismatch")
            or rr[10].get("error_code") != "schema"
            or rr[11].get("error_code") != "schema"
            or rr[12].get("error_code") != "schema"
        ):
            raise SystemExit(f"crosscheck: unexpected cursor resume/refusal results ({label}): {rr}")
        if collect_tree(csnap, "streams") != snap_before or os.path.exists(os.path.join(csnap, "lock")):
            raise SystemExit(f"crosscheck: snapshot ReadPage ({label}) mutated directory")

    run_cross_lang_cursor_proof("go-to-rust", go_driver, rust_driver)
    run_cross_lang_cursor_proof("rust-to-go", rust_driver, go_driver)

print(
    f"[ok] crosscheck ({len(boundary_cases)} boundary scenarios, "
    "byte-identical store/body/stream/compaction/readonly/open_or_init/prefix/cursor layout, Go<->Rust cross-open, "
    f"{len(inputs)} producer instants)"
)
PY
