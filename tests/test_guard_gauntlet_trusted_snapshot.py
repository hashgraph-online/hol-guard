"""Qualification judges a candidate by the trusted catalog as preflight saw it.

Other agents advance the shared verifier checkout to newer main during an hour-long
run. A case changed or removed there must not void a run the candidate passed.
"""

from __future__ import annotations

import json
import shutil
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from ci.gauntlet import catalog, interruptions, qualify
from ci.gauntlet.catalog import CATALOG, EXEMPT_ORACLES, load_catalog

from .test_guard_gauntlet_qualify import SHA, _args, _fake_setup, _summary


@pytest.fixture(autouse=True)
def _unpinned(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(interruptions, "_pinned_exempt_ids", None)
    interruptions._trusted_exempt_ids.cache_clear()
    yield
    interruptions._trusted_exempt_ids.cache_clear()


def test_verification_uses_the_trusted_catalog_captured_at_preflight(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cases = [{"id": "a", "outcome": "pass", "reason": "ok"}]
    verify_calls = _fake_setup(monkeypatch, tmp_path, [_summary(cases, True)])
    order: list[str] = []
    snapshot = load_catalog()
    exempt = next(s for s in snapshot if s.oracle in EXEMPT_ORACLES)
    # Newer main drops the exempt case and changes another one.
    later = tuple(replace(s, prompt="moved") for s in snapshot if s.id != exempt.id)

    def loader(*_args: Any) -> tuple:
        order.append("catalog")
        return later if "attempt" in order else snapshot

    monkeypatch.setattr(catalog, "load_catalog", loader)
    monkeypatch.setattr(interruptions, "load_catalog", loader)
    attempt = qualify.run_attempt

    def recording_attempt(*args: Any, **kwargs: Any) -> int:
        order.append("attempt")
        return attempt(*args, **kwargs)

    monkeypatch.setattr(qualify, "run_attempt", recording_attempt)
    assert qualify.main(_args(tmp_path)) == 0
    assert order[:2] == ["catalog", "attempt"]
    assert verify_calls[0][1]["trusted"] is snapshot
    # Interruption exemptions come from the same preflight snapshot.
    assert interruptions.is_benign(exempt) is False


def test_verify_report_judges_against_the_supplied_trusted_catalog(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import ci.gauntlet.verify as verify

    source = tmp_path / "source"
    (source / "ci" / "gauntlet").mkdir(parents=True)
    shutil.copyfile(CATALOG, source / "ci" / "gauntlet" / "scenarios.json")
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "summary.json").write_text(
        json.dumps({"schema": "hol.guard-gauntlet.evidence.v1", "candidate_sha": SHA})
    )
    trusted = load_catalog()
    first = trusted[0]
    changed = (replace(first, expectation="deny" if first.expectation != "deny" else "allow"), *trusted[1:])
    with pytest.raises(ValueError, match="trusted scenario contract: " + first.id):
        verify.verify_report(evidence, expected_sha=SHA, source_root=source, trusted=changed)

    # The checkout as it is now no longer exempts this case; only the snapshot does.
    exempt = next(s for s in trusted if s.oracle in EXEMPT_ORACLES)
    disk_now = tuple(replace(s, oracle="exit-zero") if s.id == exempt.id else s for s in trusted)
    monkeypatch.setattr(interruptions, "load_catalog", lambda *_a: disk_now)
    seen: list[bool] = []
    retain = verify.retain_trusted_cases

    def observe(*args: Any) -> tuple:
        seen.append(interruptions.is_benign(exempt))
        return retain(*args)

    monkeypatch.setattr(verify, "retain_trusted_cases", observe)
    # The unchanged snapshot passes the contract check and fails only on the missing catalog digest.
    with pytest.raises(ValueError, match="scenario catalog changed after evidence was produced"):
        verify.verify_report(evidence, expected_sha=SHA, source_root=source, trusted=trusted)
    # During the call the snapshot's exemption applies; afterwards nothing is left pinned.
    assert seen == [False]
    assert interruptions.is_benign(exempt) is True

    # A call without a snapshot uses the disk catalog, even after an earlier pin.
    interruptions.pin_trusted_catalog(trusted)
    with pytest.raises(ValueError):
        verify.verify_report(evidence, expected_sha=SHA, source_root=source)
    assert seen[-1] is True
