#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Controls for release-crates.py: publishable crate list, publish = true
# (direct and workspace-inherited), version match, and .cargo_vcs_info.json.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"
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
PY
echo '[ok] release-crates controls: plan, publish = true, vcs-info'
