from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace


def _batch(*, record_count: int, pages: int = 1, more: bool = False, failed: bool = False, **signals: object) -> bytes:
    value: dict[str, object] = {
        "schema": "guard-hook-direct-evidence-batch.v1",
        "record_count": record_count,
        "pages": pages,
        "more": more,
        "failed": failed,
        "epoch": "e1",
        **signals,
    }
    return json.dumps(value).encode()


def _host(tmp_path: Path) -> SimpleNamespace:
    return SimpleNamespace(
        guard_home=tmp_path,
        policy_snapshot_publisher=object(),
        activity_writer=None,
    )
