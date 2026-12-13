"""Print the packaged projection of the Rust install/connect guide."""

from __future__ import annotations

import json
import sys
from importlib.resources import files
from typing import TextIO

from .render import emit_guard_payload

_MAX_GUIDE_BYTES = 16 * 1024


def run_install_connect_guide(
    *, as_json: bool, output_stream: TextIO | None = None, error_stream: TextIO | None = None
) -> int:
    resource = (
        files("codex_plugin_scanner.guard.contracts")
        .joinpath("data")
        .joinpath("guides")
        .joinpath("install-connect.v1.json")
    )
    try:
        with resource.open("rb") as stream:
            contents = stream.read(_MAX_GUIDE_BYTES + 1)
        if len(contents) > _MAX_GUIDE_BYTES:
            raise ValueError("guide resource exceeds size limit")
        payload = json.loads(contents)
        if (
            not isinstance(payload, dict)
            or payload.get("target") != "install-connect"
            or not isinstance(payload.get("summary"), str)
            or not isinstance(payload.get("commands"), list)
            or not isinstance(payload.get("share_commands"), dict)
        ):
            raise ValueError("guide resource is invalid")
    except (OSError, ValueError):
        print(
            "Guard's offline install/connect guide is unavailable. Reinstall HOL Guard.",
            file=error_stream if error_stream is not None else sys.stderr,
        )
        return 1
    emit_guard_payload("explain", payload, as_json, output_stream=output_stream)
    return 0
