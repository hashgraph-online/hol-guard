from __future__ import annotations

import json
from pathlib import Path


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


class _Host:
    def __init__(self, guard_home: Path) -> None:
        self.guard_home = guard_home
        self.policy_snapshot_publisher: object = object()
        self.activity_writer: object | None = None


def _host(tmp_path: Path) -> _Host:
    return _Host(tmp_path)
