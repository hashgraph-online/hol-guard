"""Finite current/prior compact launch projection and local mapping parity."""

from __future__ import annotations

import copy
import hashlib
import json
import unittest
from pathlib import Path, PurePosixPath, PureWindowsPath
from types import SimpleNamespace
from unittest.mock import patch

from codex_plugin_scanner.guard import codex_hook_launch_runtime, native_runtime, runtime_identity_launch_groups
from codex_plugin_scanner.guard.runtime_identity_assessment import RuntimeIdentityError, run_native_identity_command
from codex_plugin_scanner.guard.runtime_identity_candidates import _map_launches, _Server
from codex_plugin_scanner.guard.runtime_identity_launch_groups import parse_launch_projection
from codex_plugin_scanner.guard.runtime_identity_probe import _parse_result

_FEATURE = "runtime-identity-launch-v1"
_COMPACT = "runtime-identity-launch-groups-v1"
_PATHS = [str(Path(Path.cwd().anchor) / leaf) for leaf in ("a", "b")]
_OBSERVATIONS = [
    {
        "requested_path": path,
        "location_id": "path:" + hashlib.sha256(b"guard.runtime-probe-location.v1\0" + path.encode()).hexdigest(),
        "state": "unknown",
        "artifact_id": None,
        "resolved_path": None,
        "reason": "synthetic",
    }
    for path in _PATHS
]
_LOCATIONS = [{key: row[key] for key in ("location_id", "state", "artifact_id")} for row in _OBSERVATIONS]
_RAW = [
    {
        "index": 0,
        "state": "resolved",
        "lookup": "search_path",
        "targets": [{"path": _PATHS[1], "role": "launch"}, {"path": _PATHS[0], "role": "interpreter"}],
    },
    {"index": 1, "state": "unresolved", "lookup": "configured_path", "targets": []},
    {"index": 2, "state": "resolved", "lookup": "search_path", "targets": []},
    {"index": 3, "state": "resolved", "lookup": "search_path", "targets": [{"path": _PATHS[0], "role": "launch"}]},
    {"index": 4, "state": "resolved", "lookup": "search_path", "targets": [{"path": _PATHS[0], "role": "launch"}]},
]
_PROJECTED = {
    "count": 5,
    "groups": [[[0, "interpreter"], [3, "launch"], [4, "launch"]], [[0, "launch"]]],
    "unresolved": [[1, "configured_path"]],
    "truncated_only": [2],
}


def _result(*, compact: bool) -> dict[str, object]:
    result: dict[str, object] = {
        "schema": "guard.runtime-identity-probe.v1",
        "artifacts": [],
        "locations": _LOCATIONS,
        "observations": _OBSERVATIONS,
        "candidate_limit_reached": True,
    }
    result["launch_projection" if compact else "launches"] = _PROJECTED if compact else _RAW
    return copy.deepcopy(result)


class LaunchGroupsTests(unittest.TestCase):
    def test_mapping_preserves_roles_duplicate_labels_and_partial_inventory(self) -> None:
        servers = [
            _Server("claude-code", "first", "node"),
            _Server("cursor", "unresolved", "./missing"),
            _Server("cursor", "truncated", "later"),
            _Server("codex", "dupe", "node"),
            _Server("codex", "dupe", "node"),
        ]
        old = _map_launches(servers, _parse_result(_result(compact=False)))
        new = _map_launches(servers, _parse_result(_result(compact=True)))
        self.assertEqual(new, old)
        self.assertTrue(new.truncated)
        self.assertEqual(new.unresolved[0].command, "./missing")
        self.assertEqual(
            new.candidates[0].sources, (("claude-code", "first", "interpreter"), ("codex", "dupe", "launch"))
        )
        with self.assertRaises(RuntimeIdentityError):
            _map_launches(servers[:-1], _parse_result(_result(compact=True)))

    def test_strict_partition_and_group_shape(self) -> None:
        malformed = [
            {"count": True},
            {"count": 2049},
            {"groups": []},
            {"groups": [[], [[0, "launch"]]]},
            {"groups": [[[0, "interpreter"], [0, "launch"]], [[3, "launch"]]]},
            {"groups": [[[3, "launch"], [0, "interpreter"], [4, "launch"]], [[0, "launch"]]]},
            {"groups": [[[0, "interpreter"], [3, "unknown"], [4, "launch"]], [[0, "launch"]]]},
            {"groups": [[[0, "launch"], [3, "launch"], [4, "launch"]], [[0, "launch"]]]},
            {"groups": [[[True, "interpreter"], [3, "launch"], [4, "launch"]], [[0, "launch"]]]},
            {"groups": [[[5, "interpreter"], [3, "launch"], [4, "launch"]], [[0, "launch"]]]},
            {"unresolved": [[0, "search_path"]]},
            {"unresolved": [[1, "missing"]]},
            {"truncated_only": [1, 2]},
            {"truncated_only": [2, 2]},
            {"truncated_only": []},
            {"new_field": "raw payload"},
        ]
        for changed in malformed:
            with self.subTest(changed=changed), self.assertRaises(RuntimeIdentityError):
                parse_launch_projection({**_PROJECTED, **changed}, _OBSERVATIONS, _LOCATIONS, True)
        for observations in (_OBSERVATIONS[::-1], [_OBSERVATIONS[0], _OBSERVATIONS[0]]):
            with self.assertRaises(RuntimeIdentityError):
                parse_launch_projection(_PROJECTED, observations, _LOCATIONS, True)
        with self.assertRaises(RuntimeIdentityError):
            parse_launch_projection(_PROJECTED, _OBSERVATIONS, _LOCATIONS, False)
        result = _result(compact=True)
        result["launches"] = _RAW
        with self.assertRaises(RuntimeIdentityError):
            _parse_result(result)

        # Compact rows must bind the exact observation and location IDs, state,
        # artifact and path. Legacy direct callers retain the existing parser.
        for changed in [
            {"requested_path": ""},
            {"requested_path": "relative"},
            {"requested_path": _PATHS[0] + "\0suffix"},
            {"requested_path": _PATHS[0] + "\ud800"},
            {"requested_path": _PATHS[0] + "-changed"},
            {"location_id": "path:wrong"},
            {"state": "present"},
            {"artifact_id": "forged"},
        ]:
            observations = [{**_OBSERVATIONS[0], **changed}, _OBSERVATIONS[1]]
            with self.subTest(observation_case=ascii(changed)), self.assertRaises(RuntimeIdentityError):
                parse_launch_projection(_PROJECTED, observations, _LOCATIONS, True)
        for changed in [
            {"location_id": "path:wrong"},
            {"state": "missing"},
            {"artifact_id": "forged"},
        ]:
            locations = [{**_LOCATIONS[0], **changed}, _LOCATIONS[1]]
            with self.subTest(location=changed), self.assertRaises(RuntimeIdentityError):
                parse_launch_projection(_PROJECTED, _OBSERVATIONS, locations, True)
        for locations in (_LOCATIONS[:1], _LOCATIONS[::-1], [_LOCATIONS[0], _LOCATIONS[0]]):
            with self.assertRaises(RuntimeIdentityError):
                parse_launch_projection(_PROJECTED, _OBSERVATIONS, locations, True)
        result = _result(compact=True)
        del result["candidate_limit_reached"]
        with self.assertRaises(RuntimeIdentityError):
            _parse_result(result)
        for artifact_id in ([], {}, None, "", 7):
            result = _result(compact=True)
            result["artifacts"] = [{"artifact_id": artifact_id}]
            with self.subTest(artifact_id=artifact_id), self.assertRaises(RuntimeIdentityError):
                _parse_result(result)
        result = _result(compact=True)
        result["artifacts"] = [{"artifact_id": "duplicate"}, {"artifact_id": "duplicate"}]
        with self.assertRaises(RuntimeIdentityError):
            _parse_result(result)

    def test_drive_relative_requested_path_preserves_windows_legacy_mapping_only(self) -> None:
        requested = r"C:tools\node.exe"
        resolved = r"C:\workspace\tools\node.exe"
        projection = {"count": 1, "groups": [[[0, "launch"]]], "unresolved": [], "truncated_only": []}
        servers = [_Server("cursor", "drive-relative", requested)]

        def response(
            path: str, canonical: str | None, state: str, *, compact: bool, identity_path: str | None = None
        ) -> dict[str, object]:
            digest = hashlib.sha256(b"guard.runtime-probe-location.v1\0" + (identity_path or path).encode())
            identity = "path:" + digest.hexdigest()
            artifact = "artifact:synthetic" if state == "present" else None
            location = {"location_id": identity, "state": state, "artifact_id": artifact}
            artifacts = []
            if artifact:
                artifacts.append(
                    {
                        "artifact_id": artifact,
                        "family": "node",
                        "os": "windows",
                        "arch": "x86_64",
                        "identity_assurance": "self_reported",
                        "executable_sha256": "a" * 64,
                    }
                )
            result: dict[str, object] = {
                "schema": "guard.runtime-identity-probe.v1",
                "artifacts": artifacts,
                "locations": [location],
                "observations": [{**location, "requested_path": path, "resolved_path": canonical, "reason": None}],
                "candidate_limit_reached": False,
            }
            if compact:
                result["launch_projection"] = projection
            else:
                result["launches"] = [
                    {
                        "index": 0,
                        "state": "resolved",
                        "lookup": "configured_path",
                        "targets": [{"path": path, "role": "launch"}],
                    }
                ]
            return result

        # Exercise Windows path grammar on every ordinary local test platform;
        # the live native resolution behavior itself is unchanged.
        with patch.object(runtime_identity_launch_groups, "Path", PureWindowsPath):
            for path in (requested, r"d:one.exe", "Z:tools/node.exe", resolved):
                for state, canonical in (("present", resolved), ("unknown", resolved), ("missing", None)):
                    with self.subTest(path=path, state=state):
                        old = _map_launches(servers, _parse_result(response(path, canonical, state, compact=False)))
                        new = _map_launches(servers, _parse_result(response(path, canonical, state, compact=True)))
                        self.assertEqual(new, old)
                        self.assertEqual(new.candidates[0].path, path)
            for path in ("relative", r"\rooted", "C:", r"\\server", "É:tools/node.exe", requested + "\0suffix"):
                with self.subTest(path=path), self.assertRaises(RuntimeIdentityError):
                    _parse_result(response(path, None, "missing", compact=True))
            with self.assertRaises(RuntimeIdentityError):
                _parse_result(response(requested, requested, "present", compact=True))
            forged = response(r"C:other\node.exe", resolved, "present", compact=True, identity_path=requested)
            with self.assertRaises(RuntimeIdentityError):
                _parse_result(forged)
        with patch.object(runtime_identity_launch_groups, "Path", PurePosixPath), self.assertRaises(RuntimeIdentityError):
            _parse_result(response(requested, None, "missing", compact=True))

    def test_negotiation_uses_one_selected_runtime_and_one_launch(self) -> None:
        request = {"launches": [{"command": "node", "launch_dir": "/synthetic"}], "environment": {"PATH": "/a"}}
        binary = Path("/synthetic/current-or-prior-native")
        for compact_supported, expected in ((False, False), (True, True)):
            with self.subTest(compact_supported=compact_supported):
                selected = SimpleNamespace(
                    available=True,
                    compatible=True,
                    identity=SimpleNamespace(path=binary),
                    capabilities=SimpleNamespace(features={_FEATURE, _COMPACT} if compact_supported else {_FEATURE}),
                )
                response = {"ok": True, "result": _result(compact=expected)}
                completed = codex_hook_launch_runtime.BoundedHookProcessResult(0, json.dumps(response), False, False)
                with (
                    patch.object(native_runtime, "native_runtime_status", return_value=selected) as status,
                    patch.object(native_runtime, "_windows_native_dll_directories", return_value=[]),
                    patch.object(
                        codex_hook_launch_runtime, "run_isolated_hook_process", return_value=completed
                    ) as launch,
                ):
                    result = run_native_identity_command(
                        _FEATURE, "runtime-identity-probe", request, compact_launches=True
                    )
                self.assertEqual(result, response)
                status.assert_called_once_with()
                launch.assert_called_once()
                self.assertEqual(launch.call_args.args[0], (str(binary), "runtime-identity-probe", "--stdin"))
                self.assertEqual(
                    json.loads(launch.call_args.kwargs["input_text"]),
                    {**request, **({"compact_launches": True} if expected else {})},
                )
                self.assertEqual(launch.call_args.kwargs["output_limit"], 4 * 1024 * 1024)
                self.assertEqual(launch.call_args.kwargs["launcher"], binary)

    def test_unsolicited_or_missing_projection_is_refused_without_retry(self) -> None:
        for support, compact_response in ((True, False), (False, True)):
            selected = SimpleNamespace(
                available=True,
                compatible=True,
                identity=SimpleNamespace(path=Path("/synthetic/runtime")),
                capabilities=SimpleNamespace(features={_FEATURE, _COMPACT} if support else {_FEATURE}),
            )
            response = {"ok": True, "result": _result(compact=compact_response)}
            result = codex_hook_launch_runtime.BoundedHookProcessResult(0, json.dumps(response), False, False)
            with (
                patch.object(native_runtime, "native_runtime_status", return_value=selected) as status,
                patch.object(native_runtime, "_windows_native_dll_directories", return_value=[]),
                patch.object(codex_hook_launch_runtime, "run_isolated_hook_process", return_value=result) as launch,
                self.assertRaises(RuntimeIdentityError),
            ):
                run_native_identity_command(_FEATURE, "runtime-identity-probe", {"launches": []}, compact_launches=True)
            status.assert_called_once_with()
            launch.assert_called_once()
