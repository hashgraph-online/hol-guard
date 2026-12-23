"""Installed fleet report proof, with no peer switch on the prior path."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

_PROBE = """
import hashlib
import json
import os
import sys
from datetime import datetime
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

import codex_plugin_scanner
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.native_runtime import _manifest_for_bundled_identity, native_runtime_status
from codex_plugin_scanner.guard.runtime import fleet_posture as fleet
from codex_plugin_scanner.guard.store import GuardStore

root, wheel = map(Path, sys.argv[1:3])
kind = sys.argv[3]
package = Path(codex_plugin_scanner.__file__).resolve().parent
assert sys.prefix != sys.base_prefix and package.is_relative_to(Path(sys.prefix).resolve())
with ZipFile(wheel) as archive:
    name = "guard/runtime/fleet_posture.py"
    assert (package / name).read_bytes() == archive.read(f"codex_plugin_scanner/{name}")
    candidate = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))

feature = "native-fleet-posture-store-projection-v1"
status = native_runtime_status()
assert status.available and status.compatible and status.identity and status.capabilities
assert status.identity.path.resolve() == Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve()
with status.identity.path.open("rb") as binary:
    assert hashlib.file_digest(binary, "sha256").hexdigest() == status.identity.sha256
if kind == "current":
    assert status.capabilities.build_sha == candidate["source_sha"]
    assert status.identity.sha256 == candidate["runtime_sha256"]
else:
    assert kind == "previous"
    manifest, _ = _manifest_for_bundled_identity(status.identity, expected_package_version="3.62.0")
    assert manifest and manifest.source_sha == "6da3cd22aa1d7bc0b2e8f20adedcea2c3c3355ce"
    assert status.capabilities.build_sha == manifest.source_sha
    assert status.identity.sha256 == manifest.runtime_sha256
    assert status.identity.sha256 != candidate["runtime_sha256"]
assert (feature in status.capabilities.features) == (kind == "current")

home = root / "custom-guard"
store = GuardStore(home, prime_policy_integrity=False)
stamp = "2026-10-02T00:00:00+00:00"
store.set_sync_payload(
    "fleet_posture_aibom_items",
    {"rows": [{
        "harness": "codex",
        "artifact_type": "skill",
        "artifact_name": "synthetic-fleet-inventory-item",
        "config_path": str(root / "SKILL.md"),
        "source_scope": "workspace",
        "present": True,
        "first_seen_at": stamp,
        "last_seen_at": stamp,
    }]},
    stamp,
)
settings = fleet.FleetPostureSettings(
    context=HarnessContext(home_dir=root / "user", workspace_dir=None, guard_home=home),
    now=datetime.fromisoformat(stamp),
    reporting_enabled=True,
    force_full=True,
)
assert fleet._native_inventory_owner(store) == (kind == "current")
with patch.object(store, "_native_store_call", wraps=store._native_store_call) as store_calls, patch.object(
    fleet, "native_runner_authority", wraps=fleet.native_runner_authority,
) as authority_calls:
    result = fleet.build_fleet_posture_state(store, [], settings)

assert result.mode == "full" and result.advanced_inventory
assert {item["name"] for item in result.payload["inventory"]["items"]} == {"synthetic-fleet-inventory-item"}
native_methods = [call.args[0] for call in store_calls.call_args_list]
legacy_kinds = [call.args[0] for call in authority_calls.call_args_list]
assert native_methods.count("fleet_posture_build_from_store") == int(kind == "current")
assert legacy_kinds.count("fleet_posture_build") == int(kind == "previous")
if kind == "current":
    # Run the same builder and store through the prior route; no fixtures replace production reads.
    with patch.object(fleet, "_native_inventory_owner", return_value=False):
        assert fleet.build_fleet_posture_state(store, [], settings) == result
after = native_runtime_status()
assert after.identity and (after.identity.path, after.identity.sha256) == (status.identity.path, status.identity.sha256)
"""


@pytest.mark.skipif(
    os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires the isolated candidate wheel"
)
def test_installed_fleet_inventory_projection(tmp_path: Path) -> None:
    environment = os.environ.copy()
    home = tmp_path / "user"
    home.mkdir()
    for name in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME"):
        environment[name] = str(home)
    environment["HOL_GUARD_NATIVE"] = "force"
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            _PROBE,
            str(tmp_path),
            environment["HOL_GUARD_MCP_INSTALLED_WHEEL"],
            environment["HOL_GUARD_MCP_RUNTIME_KIND"],
        ],
        cwd=tmp_path,
        env=environment,
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    assert result.returncode == 0, result.stderr
