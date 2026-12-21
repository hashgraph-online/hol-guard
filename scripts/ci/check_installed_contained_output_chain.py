"""Prove the installed wheel executes bounded chains through its native owner."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.guard.mdm import runtime_request
from codex_plugin_scanner.guard.runtime import contained_output_filters as filters


def main() -> None:
    assert sys.flags.isolated
    prefix = Path(sys.prefix).resolve()
    module = Path(filters.__file__).resolve()
    assert module.is_relative_to(prefix)
    status = native_runtime.native_runtime_status()
    manifest, capability, identity = status.manifest, status.capabilities, status.identity
    assert status.mode == "auto" and status.available and status.compatible
    assert manifest is not None and capability is not None and identity is not None
    bundled = module.parents[2] / "_native"
    program = "hol-guard-runtime.exe" if os.name == "nt" else "hol-guard-runtime"
    assert identity.path.resolve() == (bundled / program).resolve()
    assert identity.sha256 == manifest.runtime_sha256 and capability.build_sha == manifest.source_sha
    assert filters._CHAIN_FEATURE in capability.features

    cases: list[tuple[str, tuple[filters.Stage, ...], tuple[str, str, int]]] = [
        (
            "one\r\ntwo\x85three\u2028four\u2029last",
            (("tail", "3"), ("head", "2"), ("cat",)),
            ("three\u2028four\u2029", "", 0),
        ),
        (
            "α\udc80\nβ\udcff\r\n",
            (("head", "-c", "3"), ("tail", "-c", "2"), ("cat",)),
            ("\udcb1\udc80", "", 0),
        ),
        (
            "fixture one\nignored\nfixture two\n",
            (("tail", "3"), ("grep", "fixture"), ("head", "1")),
            ("fixture one\n", "", 0),
        ),
        ("not matched\n", (("grep", "fixture"), ("head", "1")), ("", "", 0)),
        ("not matched\n", (("grep", "fixture"),), ("", "", 1)),
    ]
    transport = native_runtime._run_native_process
    observed: list[dict[str, object]] = []

    def observe(executable: Path, args: tuple[str, ...], **kwargs: Any) -> str | None:
        if args == (filters._MATCH_COMMAND, "--stdin"):
            assert executable.resolve() == identity.path.resolve()
            request = json.loads(kwargs["input_text"])
            assert request["schema"] == filters._CHAIN_SCHEMA
            assert kwargs["output_limit"] == filters._MATCH_OUTPUT_LIMIT
            observed.append(request)
        return transport(executable, args, **kwargs)

    def forbidden(*_args: object, **_kwargs: object) -> Any:
        raise AssertionError("selected chain unexpectedly entered compatibility")

    for text, stages, expected in cases:
        assert filters._apply_filters_compat(text, stages) == expected
        with (
            patch.object(native_runtime, "_run_native_process", observe),
            patch.object(filters, "_apply_filters_compat", forbidden),
        ):
            assert filters.apply_filters(text, stages) == expected
    assert len(observed) == len(cases)

    # Pure bounds keep the old always-available host behavior.
    with patch.object(runtime_request, "runtime_answer", forbidden):
        assert filters.apply_filters("one\ntwo\n", (("tail", "1"),)) == ("two\n", "", 0)

    # Non-roundtripping surrogateescape text and inputs that exceed the
    # launcher cap need the old stage-wise compatibility path.
    answer = runtime_request.runtime_answer

    def legacy_only(feature: str, *args: Any, **kwargs: Any) -> dict[str, object] | None:
        assert feature == filters._MATCH_FEATURE
        return answer(feature, *args, **kwargs)

    with patch.object(runtime_request, "runtime_answer", legacy_only):
        text = "\udcc2\udc85remaining"
        assert filters.apply_filters(text, (("head", "1"), ("cat",))) == ("\x85remaining", "", 0)
        text = "fixture\n" + "x" * (13 * 1024 * 1024)
        assert filters.apply_filters(text, (("head", "1"), ("grep", "fixture"))) == ("fixture\n", "", 0)

    # A failed selected response must never replay through compatibility.
    def refused(*args: Any, **kwargs: Any) -> None:
        assert args[0] == filters._CHAIN_FEATURE
        assert args[2]()["schema"] == filters._CHAIN_SCHEMA

    with (
        patch.object(runtime_request, "runtime_answer", refused),
        patch.object(filters, "_apply_filters_compat", forbidden),
    ):
        assert filters.apply_filters("one\ntwo\n", (("grep", "fixture"), ("head", "1"))) == (
            "",
            "hol-guard: the output filter chain did not finish\n",
            2,
        )

    # An older advertised feature set explicitly takes the old path.
    with patch.object(runtime_request, "runtime_answer", return_value=None):
        assert filters.apply_filters("one\ntwo\n", (("grep", "one"), ("head", "1"))) == (
            "",
            "hol-guard: grep: native runtime unavailable\n",
            0,
        )


if __name__ == "__main__":
    main()
