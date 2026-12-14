"""Exercise offline advisory reads from the dashboard CI wheel in default auto mode."""

from __future__ import annotations

import io
import json
import os
import runpy
import sys
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import cast
from unittest.mock import patch
from zipfile import ZipFile


def _console(console: Path, home: Path, *args: str) -> str:
    output = io.StringIO()
    argv = [str(console), "advisories", "--home", str(home), *args]
    with patch.object(sys, "argv", argv), redirect_stdout(output):
        try:
            _ = runpy.run_path(str(console), run_name="__main__")
        except SystemExit as exc:
            if exc.code != 0:
                raise
        else:
            raise RuntimeError("installed console script did not exit")
    return output.getvalue()


def _check_package(wheel: Path) -> Path:
    from codex_plugin_scanner.guard.cli import advisory_cache_read
    from codex_plugin_scanner.guard.native_runtime import native_runtime_status

    console = Path(sys.executable).parent / "hol-guard"
    prefix = Path(sys.prefix).resolve()
    module = Path(advisory_cache_read.__file__).resolve()
    if not module.is_relative_to(prefix) or not console.is_file() or not console.resolve().is_relative_to(prefix):
        raise RuntimeError("advisory reads must load from the installed wheel")

    package = module.parents[2]
    bundled = package / "_native"
    with ZipFile(wheel) as archive:

        def archived(path: str) -> bytes:
            return archive.read(f"codex_plugin_scanner/{path}")

        for path in ("guard/cli/advisory_cache_read.py", "guard/cli/commands_dispatch_admin.py"):
            if (package / path).read_bytes() != archived(path):
                raise RuntimeError("installed advisory source does not match the sealed wheel")
        manifest_bytes = archived("_native/runtime-manifest.json")
        with archive.open("codex_plugin_scanner/_native/hol-guard-runtime") as runtime:
            digest = sha256()
            for chunk in iter(lambda: runtime.read(1024 * 1024), b""):
                digest.update(chunk)
            runtime_sha = digest.hexdigest()
    if (bundled / "runtime-manifest.json").read_bytes() != manifest_bytes:
        raise RuntimeError("installed advisory manifest does not match the sealed wheel")
    expected = cast(dict[str, object], json.loads(manifest_bytes))

    status = native_runtime_status()
    manifest, capabilities, identity = status.manifest, status.capabilities, status.identity
    if (
        status.mode != "auto"
        or not status.available
        or not status.compatible
        or manifest is None
        or capabilities is None
        or identity is None
        or identity.path.resolve() != (bundled / "hol-guard-runtime").resolve()
        or not identity.sha256 == manifest.runtime_sha256 == expected["runtime_sha256"] == runtime_sha
        or not capabilities.build_sha == manifest.source_sha == expected["source_sha"]
        or capabilities.runtime_version != manifest.package_version
        or "guard-store-advisory-cli-read-v4" not in capabilities.features
    ):
        raise RuntimeError("installed runtime identity or advisory read capability did not verify")

    return console


def _exercise(console: Path, root: Path) -> None:
    from codex_plugin_scanner.guard.cli import advisory_cache_read
    from codex_plugin_scanner.guard.store import GuardStore

    home = root / "guard"
    real_call = GuardStore._native_store_call
    reads: list[dict[str, object]] = []

    def observe(
        store: GuardStore, method: str, args: dict[str, object], *, busy_timeout_seconds: float | None = None
    ) -> object:
        if method == "list_cached_advisories":
            raise AssertionError("the compatible installed runtime must not use the legacy store read")
        result: object = real_call(store, method, args, busy_timeout_seconds=busy_timeout_seconds)
        if method == "read_cached_advisory_cli_page_v4":
            reads.append(args)
        return result

    with (
        patch.object(GuardStore, "_native_store_call", observe),
        patch.object(advisory_cache_read, "_legacy_read", side_effect=AssertionError("used legacy advisory fallback")),
    ):
        assert json.loads(_console(console, home, "list", "--json"))["items"] == []
        assert "0 cached" in _console(console, home, "list")
        missing = {"error": "advisory 'sample-alias' not found"}
        assert json.loads(_console(console, home, "explain", "sample-alias", "--json")) == missing
        assert "not found" in _console(console, home, "explain", "sample-alias")

        store = GuardStore(home)
        older: dict[str, object] = {"id": "excluded-older", "headline": "Older critical sample", "severity": "critical"}
        visible: dict[str, object] = {
            "id": "sample-primary",
            "advisory_id": "sample-alias",
            "severity": "HIGH",
            "headline": "Visible high sample",
        }
        assert store.cache_advisories([older], "2026-10-15T00:00:00Z") == 1
        assert (
            store.cache_advisories(
                [
                    visible,
                    {"id": "sample-alias", "severity": "low", "headline": "Later alias sample"},
                    *({"id": f"recent-{i}", "severity": "low"} for i in range(98)),
                ],
                "2026-10-16T00:00:00Z",
            )
            == 100
        )

        visible_result = {"cache_key": "*****", "updated_at": "2026-10-16T00:00:00Z", **visible}
        older_result = {"cache_key": "*****", "updated_at": "2026-10-15T00:00:00Z", **older}
        assert json.loads(_console(console, home, "list", "--severity", "high", "--json"))["items"] == [visible_result]
        listing = _console(console, home, "list", "--severity", "high")
        assert "Visible high sample" in listing and "Older critical sample" not in listing
        assert json.loads(_console(console, home, "explain", "sample-alias", "--json")) == visible_result
        explanation = _console(console, home, "explain", "sample-alias")
        assert "Visible high sample" in explanation and "Later alias sample" not in explanation
        assert json.loads(_console(console, home, "explain", "excluded-older", "--json")) == older_result

        legacy = {"id": "null-key", "severity": "high", "headline": "Legacy advisory sample"}
        with store._connect() as connection:
            connection.execute(
                "insert into publisher_cache (publisher_key, payload_json, updated_at) values (null, ?, ?)",
                (json.dumps(legacy), "2026-10-17T00:00:00Z"),
            )
        expected_legacy = {"cache_key": "*****", "updated_at": "2026-10-17T00:00:00Z", **legacy}
        report = json.loads(_console(console, home, "list", "--severity", "high", "--json"))
        assert report["items"] == [expected_legacy, visible_result]
        assert json.loads(_console(console, home, "explain", "null-key", "--json")) == expected_legacy
        assert "Legacy advisory sample" in _console(console, home, "explain", "null-key")

        # An established decoder can accept a deep row that the native
        # general-purpose JSON value parser cannot materialize.
        depth = "[" * 905 + "null" + "]" * 905
        with store._connect() as connection:
            _ = connection.execute(
                "insert into publisher_cache values (?, ?, ?)",
                ("deep-legacy", f'{{"id":"deep-legacy","severity":"low","sample":{depth}}}', "2026-10-18T00:00:00Z"),
            )
        previous_depth = sys.getrecursionlimit()
        try:
            sys.setrecursionlimit(2000)
            report = json.loads(_console(console, home, "list", "--severity", "high", "--json"))
            assert report["items"] == [expected_legacy, visible_result]
        finally:
            sys.setrecursionlimit(previous_depth)

        # The filtered report must still report a decoding error in a later,
        # nonmatching cache row under the calling process's smaller limit.
        with store._connect() as connection:
            digits = "7" * 700
            payload = f'{{"id":"filtered-digits","severity":"low","sample":-{digits}}}'
            _ = connection.execute(
                "insert into publisher_cache values (?, ?, ?)",
                ("filtered-digits", payload, "2026-10-19T00:00:00Z"),
            )
        previous = sys.get_int_max_str_digits()
        errors = io.StringIO()
        try:
            sys.set_int_max_str_digits(640)
            with redirect_stderr(errors):
                try:
                    _ = _console(console, home, "list", "--severity", "high", "--json")
                except SystemExit as exc:
                    assert exc.code == 2
                else:
                    raise AssertionError("a filtered cache row concealed a decoding error")
            assert "640 digits" in errors.getvalue()
        finally:
            sys.set_int_max_str_digits(previous)

    assert [(call["advisory_id_json"], call["limit"], call["min_severity"], call["after"]) for call in reads] == [
        (None, 100, None, None),
        (None, 100, None, None),
        ('"sample-alias"', None, None, None),
        ('"sample-alias"', None, None, None),
        (None, 100, "high", None),
        (None, 100, "high", None),
        ('"sample-alias"', None, None, None),
        ('"sample-alias"', None, None, None),
        ('"excluded-older"', None, None, None),
        (None, 100, "high", None),
        ('"null-key"', None, None, None),
        ('"null-key"', None, None, None),
        (None, 100, "high", None),
        (None, 100, "high", None),
    ]
    assert reads[-1]["max_int_digits"] == 640


def main(wheel: Path) -> int:
    if not sys.flags.isolated or sys.prefix == sys.base_prefix or "HOL_GUARD_NATIVE_BINARY" in os.environ:
        raise RuntimeError("run with the installed virtual environment's Python -I and embedded runtime")
    with TemporaryDirectory(prefix="guard-installed-advisories-") as temporary:
        root = Path(temporary)
        with patch.dict(os.environ, {"HOME": str(root), "XDG_CACHE_HOME": str(root / "cache")}):
            _exercise(_check_package(wheel), root)
    print("Installed advisory list and explain: native text/JSON, alias resolution and newest-100 filtering verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(Path(sys.argv[1])))
