"""Bounded scanner batches must preserve the exact compact wire and file order."""

from __future__ import annotations

import json
import random
from pathlib import Path

from codex_plugin_scanner.checks import security_scan_batch, security_wire


def _reference(rows: list[tuple[bytes, str]]) -> bytes | None:
    if not rows or len(rows) > security_wire.MAX_BATCH_FILES:
        return None
    if sum(min(10_000, len(source) + 1) for _, source in rows) > security_wire.MAX_BATCH_FINDINGS:
        return None
    raw = json.dumps(
        {"schema": security_wire.BATCH_SCHEMA, "requests": [wire.decode("ascii") for wire, _ in rows]},
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("ascii")
    return raw if len(raw) <= security_wire.MAX_WIRE else None


def test_compact_batch_exact_capacity(monkeypatch):
    monkeypatch.setattr(security_wire, "MAX_WIRE", 500)
    rng = random.Random(173)
    for _ in range(120):
        rows = [
            (
                bytes(rng.randrange(128) for _ in range(rng.randrange(1, 40))),
                "a" * rng.randrange(0, 2_000),
            )
            for _ in range(rng.randrange(0, 70))
        ]
        assert security_wire.make_batch(rows) == _reference(rows)
    for n in range(400, 501):
        rows = [(b"a" * n, "")]
        assert security_wire.make_batch(rows) == _reference(rows)
    for count in (64, 65):
        rows = [(b"x", "")] * count
        assert security_wire.make_batch(rows) == _reference(rows)


def test_ordered_staging_matches_reference(monkeypatch):
    monkeypatch.setattr(security_wire, "MAX_WIRE", 240)
    monkeypatch.setattr(
        security_scan_batch, "request_for_file", lambda path, text, declared, max_matches: text.encode("ascii")
    )
    monkeypatch.setattr(security_scan_batch, "batch_results", lambda call, raw, rows: [raw] * len(rows))
    monkeypatch.setattr(security_scan_batch, "file_result", lambda call, raw, source: raw)

    class Route:
        def call(self, raw, **kwargs):
            raise AssertionError("Unexpected native call in staging test")

    rng = random.Random(283)
    texts = ["".join(rng.choice('abc\\"\n') for _ in range(rng.randrange(1, 350))) for _ in range(90)]
    texts.extend(["a"] * 70)
    expected: list[tuple[str, bytes | None]] = []
    pending: list[tuple[bytes, str]] = []

    def flush_reference():
        if pending:
            expected.extend((source, _reference(pending)) for _, source in pending)
            pending.clear()

    for source in texts:
        row = (source.encode("ascii"), source)
        if _reference([*pending, row]) is not None:
            pending.append(row)
        else:
            flush_reference()
            if _reference([row]) is None:
                expected.append((source, source.encode("ascii")))
            else:
                pending.append(row)
    flush_reference()

    scan = security_scan_batch.OrderedScan(Route())
    actual = []
    for index, source in enumerate(texts):
        actual.extend(scan.push(security_scan_batch.FileObservation(Path(str(index)), source)))
    actual.extend(scan.flush())
    assert [(row.text, result) for row, result in actual] == expected


def test_supported_unicode_profiles_preserve_non_ascii_sources(monkeypatch):
    for version in ("13.0.0", "14.0.0", "15.0.0", "15.1.0", "16.0.0"):
        monkeypatch.setattr(security_wire.unicodedata, "unidata_version", version)
        wire = security_wire.request_for_file(Path("é.py"), "é = 1", declared=False)
        assert wire is not None and json.loads(wire)["unicode_version"] == version
    assert security_wire.request_for_file(Path("fixture.py"), "\ud800", declared=False) is None


def test_single_then_batch_dispatches_in_file_order(monkeypatch):
    monkeypatch.setattr(security_wire, "MAX_WIRE", 240)
    monkeypatch.setattr(
        security_scan_batch, "request_for_file", lambda path, text, declared, max_matches: text.encode("ascii")
    )
    dispatched = []

    class Route:
        def call(self, raw, **_kwargs):
            dispatched.append(raw)
            return raw

    monkeypatch.setattr(security_scan_batch, "batch_results", lambda call, raw, rows: [call(raw)] * len(rows))
    monkeypatch.setattr(security_scan_batch, "file_result", lambda call, raw, source: call(raw))
    scan = security_scan_batch.OrderedScan(Route())
    a = security_scan_batch.FileObservation(Path("first"), "a")
    b = security_scan_batch.FileObservation(Path("large"), "b" * 241)
    c = security_scan_batch.FileObservation(Path("last"), "c")
    assert scan.push(a) == []
    assert scan.push(b) == [(a, _reference([(b"a", "a")]))]
    assert scan.push(c) == [(b, b"b" * 241)]
    assert scan.flush() == [(c, _reference([(b"c", "c")]))]
    assert dispatched == [_reference([(b"a", "a")]), b"b" * 241, _reference([(b"c", "c")])]
