#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Controls for release-crates.py: publishable crate list, publish = true
# (direct and workspace-inherited), version match, and .cargo_vcs_info.json.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"
# shellcheck source=scripts/release-test-env.sh
source "$root/scripts/release-test-env.sh"
PYTHON_BIN="${PYTHON:-python3}"
export PYTHONDONTWRITEBYTECODE=1

"$PYTHON_BIN" -I -B "$root/scripts/release-crates.py" check >/dev/null
[[ "$("$PYTHON_BIN" -I -B "$root/scripts/release-crates.py" list)" == "recordprims" ]]

"$PYTHON_BIN" -I -B - "$root/scripts/release-crates.py" <<'PY'
import importlib.util
import io
import json
import pathlib
import sys
import tarfile
import tempfile

spec = importlib.util.spec_from_file_location("release_crates", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

# Valid workspace-inherited publish = true.
pkgs = [{"name": "recordprims", "publish": None, "dependencies": []}]
manifests = {"recordprims": {"package": {"name": "recordprims", "publish": {"workspace": True}}}}
root_m = {"workspace": {"package": {"publish": True}}}
mod.validate(pkgs, ["recordprims"], manifests, root_m)

# Refusal: workspace publish = false.
for bad_pkgs, bad_names, bad_m, bad_root in [
    ([{"name": "recordprims", "publish": [], "dependencies": []}], ["recordprims"], manifests, {"workspace": {"package": {"publish": False}}}),
    ([{"name": "recordprims", "publish": ["other"], "dependencies": []}], ["recordprims"], {"recordprims": {"package": {"name": "recordprims", "publish": ["other"]}}}, root_m),
    (pkgs, ["recordprims", "recordprims-missing"], manifests, root_m),
    (pkgs + [{"name": "recordprims-extra", "publish": None, "dependencies": []}], ["recordprims"], {**manifests, "recordprims-extra": {"package": {"publish": True}}}, root_m),
]:
    try:
        mod.validate(bad_pkgs, bad_names, bad_m, bad_root)
    except ValueError:
        continue
    raise SystemExit(f"error: accepted invalid crate plan: {bad_names}")

# vcs-info checks.
with tempfile.TemporaryDirectory() as tmp:
    crate_path = pathlib.Path(tmp) / "recordprims-0.1.0.crate"
    def write_crate(vcs):
        with tarfile.open(crate_path, "w:gz") as tf:
            if vcs is not None:
                raw = json.dumps(vcs).encode("utf-8")
                ti = tarfile.TarInfo("recordprims-0.1.0/.cargo_vcs_info.json")
                ti.size = len(raw)
                tf.addfile(ti, io.BytesIO(raw))

    commit = "a" * 40
    write_crate({"git": {"sha1": commit}, "path_in_vcs": "crates/recordprims"})
    mod.check_vcs_info(str(crate_path), "recordprims", "0.1.0", commit, "crates/recordprims")

    for bad_vcs in [
        None,
        {"git": {"sha1": "b" * 40}, "path_in_vcs": "crates/recordprims"},
        {"git": {"sha1": commit, "dirty": True}, "path_in_vcs": "crates/recordprims"},
        {"git": {"sha1": commit}, "path_in_vcs": "crates/other"},
    ]:
        write_crate(bad_vcs)
        try:
            mod.check_vcs_info(str(crate_path), "recordprims", "0.1.0", commit, "crates/recordprims")
        except ValueError:
            continue
        raise SystemExit(f"error: accepted bad vcs-info: {bad_vcs}")

    # unpack_crate controls (Python 3.11.0-compatible safe tar extraction).
    def build_archive(entries, pax_headers=None):
        with tarfile.open(crate_path, "w:gz", pax_headers=pax_headers or {}) as tf:
            for ti, payload in entries:
                if payload is not None:
                    ti.size = len(payload)
                    tf.addfile(ti, io.BytesIO(payload))
                else:
                    tf.addfile(ti)

    ok_dir = pathlib.Path(tmp) / "ok-unpack"
    ok_dir.mkdir()
    reg_cargo = tarfile.TarInfo("recordprims-0.1.0/Cargo.toml")
    reg_cargo.mode = 0o4755  # setuid bit must be stripped
    dir_src = tarfile.TarInfo("recordprims-0.1.0/src")
    dir_src.type = tarfile.DIRTYPE
    reg_lib = tarfile.TarInfo("recordprims-0.1.0/src/lib.rs")
    reg_lib.mode = 0o644
    build_archive([
        (reg_cargo, b'[package]\nname = "recordprims"\n'),
        (dir_src, None),
        (reg_lib, b"pub fn x() {}\n"),
    ])
    mod.unpack_crate(str(crate_path), str(ok_dir), "recordprims-0.1.0")
    cargo_mode = (ok_dir / "recordprims-0.1.0/Cargo.toml").stat().st_mode & 0o7777
    assert cargo_mode == 0o755, oct(cargo_mode)
    assert (ok_dir / "recordprims-0.1.0/src/lib.rs").read_bytes() == b"pub fn x() {}\n"

    # Refuse non-empty destination and symlink destination.
    try:
        mod.unpack_crate(str(crate_path), str(ok_dir), "recordprims-0.1.0")
        raise SystemExit("error: accepted non-empty destination")
    except ValueError:
        pass
    sym_dest = pathlib.Path(tmp) / "sym-dest"
    real_empty = pathlib.Path(tmp) / "real-empty"
    real_empty.mkdir()
    sym_dest.symlink_to(real_empty)
    try:
        mod.unpack_crate(str(crate_path), str(sym_dest), "recordprims-0.1.0")
        raise SystemExit("error: accepted symlink destination")
    except ValueError:
        pass

    sym_ti = tarfile.TarInfo("recordprims-0.1.0/link")
    sym_ti.type = tarfile.SYMTYPE
    sym_ti.linkname = "/etc/passwd"
    hlink_ti = tarfile.TarInfo("recordprims-0.1.0/hlink")
    hlink_ti.type = tarfile.LNKTYPE
    hlink_ti.linkname = "recordprims-0.1.0/Cargo.toml"
    fifo_ti = tarfile.TarInfo("recordprims-0.1.0/pipe")
    fifo_ti.type = tarfile.FIFOTYPE

    hostile_cases = [
        [],
        [(tarfile.TarInfo("../escape/Cargo.toml"), b"x")],
        [(tarfile.TarInfo("recordprims-0.1.0/../../escape"), b"x")],
        [(tarfile.TarInfo("/abs/Cargo.toml"), b"x")],
        [(tarfile.TarInfo("other-0.1.0/Cargo.toml"), b"x")],
        [(tarfile.TarInfo("recordprims-0.1.0"), b"x")],
        [(tarfile.TarInfo("recordprims-0.1.0/bad\\name"), b"x")],
        [(tarfile.TarInfo("recordprims-0.1.0/bad\nname"), b"x")],
        [(tarfile.TarInfo("recordprims-0.1.0/Cargo.toml"), b"1"), (tarfile.TarInfo("recordprims-0.1.0/Cargo.toml"), b"2")],
        [(tarfile.TarInfo("recordprims-0.1.0/src/lib.rs"), b"no-manifest")],
        [(tarfile.TarInfo("recordprims-0.1.0/Cargo.toml"), b"ok"), (sym_ti, None)],
        [(tarfile.TarInfo("recordprims-0.1.0/Cargo.toml"), b"ok"), (hlink_ti, None)],
        [(tarfile.TarInfo("recordprims-0.1.0/Cargo.toml"), b"ok"), (fifo_ti, None)],
    ]
    for idx, entries in enumerate(hostile_cases):
        build_archive(entries)
        dest = pathlib.Path(tmp) / f"bad-{idx}"
        dest.mkdir()
        try:
            mod.unpack_crate(str(crate_path), str(dest), "recordprims-0.1.0")
        except ValueError:
            continue
        raise SystemExit(f"error: unpack_crate accepted hostile case #{idx}")

    # Benign PAX metadata unpacks cleanly via effective-member validation, while
    # hostile PAX path/linkpath overrides on effective members are refused.
    build_archive(
        [(tarfile.TarInfo("recordprims-0.1.0/Cargo.toml"), b'[package]\nname = "recordprims"\n')],
        pax_headers={"comment": "benign"},
    )
    pax_ok = pathlib.Path(tmp) / "ok-pax-comment"
    pax_ok.mkdir()
    mod.unpack_crate(str(crate_path), str(pax_ok), "recordprims-0.1.0")
    assert (pax_ok / "recordprims-0.1.0/Cargo.toml").read_bytes() == b'[package]\nname = "recordprims"\n'

    pax_bad_ti = tarfile.TarInfo("recordprims-0.1.0/Cargo.toml")
    pax_bad_ti.pax_headers = {"path": "../../escape/Cargo.toml"}
    build_archive([(pax_bad_ti, b'[package]\nname = "recordprims"\n')])
    pax_bad = pathlib.Path(tmp) / "bad-pax-path"
    pax_bad.mkdir()
    try:
        mod.unpack_crate(str(crate_path), str(pax_bad), "recordprims-0.1.0")
        raise SystemExit("error: unpack_crate accepted PAX path override escape")
    except ValueError:
        pass
PY
echo '[ok] release-crates controls: plan, publish = true, vcs-info, unpack'
