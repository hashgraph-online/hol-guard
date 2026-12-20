"""CLI emission adapter for the resident hook renderer."""

from __future__ import annotations

import json
from collections.abc import Mapping
from contextlib import suppress
from pathlib import Path
from time import monotonic

_STANDALONE_FEATURE = "native-hook-cli-emit-standalone-v1"
_DELIVERY_FAILED_FEATURE = "native-hook-cli-emit-delivery-failed-v1"


def native_cli_hook_emit(
    harness: str,
    response: Mapping[str, object],
    *,
    event_name: str,
    guard_home: Path | None = None,
    deadline: float | None = None,
    bridge: bool = False,
    document: bool = False,
    deliver_failure: bool = False,
) -> dict[str, object] | None:
    """Read a daemon answer the way ``hol-guard hook`` prints it."""

    from .native_hook_render import _CLI_HOOK_EMIT_MAX_REQUEST_BYTES, native_render_cli

    params: dict[str, object] = {"event_name": event_name}
    try:
        response_json = json.dumps(dict(response), ensure_ascii=True, separators=(",", ":"))
    except (TypeError, ValueError, RecursionError):
        if bridge or not document or not deliver_failure:
            return None
        params["delivery_failed"] = True
    else:
        if document and deliver_failure and not bridge and len(response_json) > _CLI_HOOK_EMIT_MAX_REQUEST_BYTES:
            params["delivery_failed"] = True
        else:
            params["response_json"] = response_json
    if guard_home is not None:
        # The store this command reads. An authority block's recovery line
        # names it, so a person pasting the command repairs this install and
        # not whichever one the bare command would find.
        params["guard_home"] = str(guard_home)
    if bridge:
        params["bridge"] = True
    if document:
        params["document"] = True
        if deliver_failure:
            params["deliver_failure"] = True
        with suppress(RuntimeError):
            params["home_dir"] = str(Path.home())
    rendered = native_render_cli("cli_hook_emit", harness, params, guard_home=guard_home, deadline=deadline)
    answer = rendered[1] if rendered is not None else None
    if not document or not deliver_failure or (answer is not None and "stderr" in answer):
        return answer

    from .mdm.runtime_request import runtime_answer

    # A previous resident can still send the old document shape. Re-render
    # the settled decision without another resident request or a policy lookup.
    probe_deadline = monotonic() + 0.25
    request = {"harness": harness, "params": params}
    # Quoting the inner document can exceed the standalone wire limit even
    # when the original JSON fit. Only send an outage marker in that case.
    if not bridge and len(json.dumps(request, ensure_ascii=True)) > _CLI_HOOK_EMIT_MAX_REQUEST_BYTES:
        params = {key: value for key, value in params.items() if key != "response_json"}
        params["delivery_failed"] = True
        request = {"harness": harness, "params": params}
    canonical = runtime_answer(
        _STANDALONE_FEATURE,
        "hook-cli-emit",
        request,
        output_limit=2 * 1024 * 1024,
        deadline=probe_deadline if deadline is None else min(probe_deadline, deadline),
        bounded_input=True,
        allow_bundled_helper=True,
        extra_features=(_DELIVERY_FAILED_FEATURE,) if params.get("delivery_failed") is True else (),
    )
    return answer if canonical is None else canonical


__all__ = ["native_cli_hook_emit"]
