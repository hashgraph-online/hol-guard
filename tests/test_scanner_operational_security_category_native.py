"""Operational security native category binds lines, scores, and reporting identities."""

from __future__ import annotations

import dataclasses
import hashlib
import json
from pathlib import Path

import pytest

from codex_plugin_scanner.checks import category_native, operational_security
from codex_plugin_scanner.checks.operational_security_observations import observe
from codex_plugin_scanner.checks.operational_security_rubric import materialize, wire


def _sample(root: Path) -> None:
    workflow = root / ".github/workflows/private-workflow.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text("permissions: write-all\nsteps:\n - uses: example/private-action@v1\n", encoding="utf-8")
    (root / "package.json").write_text('{"scripts":{"preinstall":"echo synthetic-private"}}', encoding="utf-8")


def _reply(rows, labels, request):
    checks = json.loads(json.dumps([dataclasses.asdict(materialize(row)) for row in rows]))

    def slot(value):
        return f"__hol_scanner_slot_{labels.index(value)}__"

    for observed, check in zip(rows, checks, strict=True):
        for issue, finding in zip(observed.issues, check["findings"], strict=True):
            finding.pop("review_gap")
            finding["file_path"] = slot(issue.path)
            if issue.kind in ("unpinned", "write-all", "checkout", "lockfile"):
                finding["description"] = finding["description"].replace(issue.path, slot(issue.path))
            if issue.kind == "unpinned":
                finding["description"] = finding["description"].replace(issue.reference, slot(issue.reference))
        if observed.check in ("actions", "permissions", "checkout", "lockfiles") and observed.issues:
            prefix, tail = check["message"].split(": ", 1)
            for label in sorted(labels, key=len, reverse=True):
                tail = tail.replace(label, slot(label))
            check["message"] = prefix + ": " + tail
    return {
        "schema": "guard-scanner-category-result.v1",
        "category": "operational-security",
        "request_sha256": hashlib.sha256(request.encode("ascii")).hexdigest(),
        "checks": checks,
    }


@pytest.mark.parametrize(
    "mode",
    [
        "prior",
        "selected",
        "lost",
        "wrong_line",
        "bool_line",
        "missing_line",
        "wrong_pass",
        "wrong_points",
        "wrong_title",
        "wrong_path",
        "wrong_complete",
    ],
)
def test_operational_category_bound_projection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    _sample(tmp_path)
    rows = observe(tmp_path)
    expected = operational_security.run_operational_security_checks(tmp_path)
    facts, labels = wire(rows)
    calls = []

    def transport(feature, command, prepare, **options):
        calls.append(feature)
        assert feature == "native-scanner-operational-security-category-v1"
        assert command == "scanner-category-validation"
        if mode == "prior":
            return None
        request = prepare()
        assert isinstance(request, str)
        envelope = json.loads(request)
        assert envelope["facts"] == facts and envelope["slot_count"] == len(labels)
        for private in ("private-workflow", "private-action", "synthetic-private", str(tmp_path), "package.json"):
            assert private not in request
        options["on_dispatch"]()
        if mode == "lost":
            return None
        reply = _reply(rows, labels, request)
        checks = reply["checks"]
        if mode == "wrong_line":
            checks[0]["findings"][0]["line_number"] = 2
        elif mode == "bool_line":
            checks[1]["findings"][0]["line_number"] = True
        elif mode == "missing_line":
            checks[0]["findings"][0].pop("line_number")
        elif mode == "wrong_pass":
            checks[5]["passed"] = False
        elif mode == "wrong_points":
            checks[0]["points"] = 5
        elif mode == "wrong_title":
            checks[5]["findings"][0]["title"] = "false title"
        elif mode == "wrong_path":
            checks[0]["findings"][0]["file_path"] = "__hol_scanner_slot_1__"
        elif mode == "wrong_complete":
            checks[5]["completed"] = False
        return reply

    monkeypatch.setattr(category_native, "runtime_answer", transport)
    if mode != "prior":

        def no_legacy(*args, **kwargs):
            pytest.fail("Operational category attempted compatibility projection after dispatch")

        monkeypatch.setattr(operational_security, "materialize", no_legacy)
    if mode in ("prior", "selected"):
        assert operational_security.run_operational_security_checks(tmp_path) == expected
    else:
        with pytest.raises(category_native.NativeCategoryValidationError):
            operational_security.run_operational_security_checks(tmp_path)
    assert calls == ["native-scanner-operational-security-category-v1"]
