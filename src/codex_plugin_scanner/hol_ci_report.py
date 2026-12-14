"""Opt-in scan summary sent to HOL Plugins from a public repository's own run.

The report carries the repository, commit, run, scanner version, plugin folder,
score, grade and finding counts. It never carries code, file contents, paths
other than the scanned folder, or finding text. GitHub's OIDC token proves
which repository, commit and run sent it; its audience is the sha256 of the
exact body. Any failure is reported as a warning and never fails the job.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass
from http.client import HTTPException
from typing import Protocol, TypedDict
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

from typing_extensions import Unpack

HOL_CI_REPORT_URL = "https://hol.org/api/plugins/ci-reports"
HOL_CI_REPORT_SCHEMA = "hol.plugin-ci-report.v1"
HOL_CI_REPORT_AUDIENCE_PREFIX = "hol-plugin-ci-report:"
_SEVERITIES = ("critical", "high", "medium", "low", "info")
_FOLDER_PATTERN = re.compile(r"^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$")
_DRIVE_PATTERN = re.compile(r"^[A-Za-z]:")
_TIMEOUT_SECONDS = 10
_NATIVE_SCHEMA = "guard.scanner-ci-report.v1"
_NATIVE_FEATURE = "native-scanner-ci-report-v1"
_NATIVE_LIMIT = 48 * 1024


class _Readable(Protocol):
    def read(self) -> bytes: ...


Opener = Callable[..., AbstractContextManager[_Readable]]


def report_folder(plugin_dir: str) -> str:
    """Return the scanned folder relative to the repository root, or "" for the root or anything unusual."""
    raw = plugin_dir.strip()
    # Absolute paths (POSIX, UNC, root-relative or drive-letter Windows) are host paths, not repository folders.
    if raw.startswith(("/", "\\")) or _DRIVE_PATTERN.match(raw):
        return ""
    candidate = raw.replace("\\", "/").strip("/")
    while candidate.startswith("./"):
        candidate = candidate[2:]
    if candidate in {"", "."} or len(candidate) > 200:
        return ""
    if not _FOLDER_PATTERN.match(candidate) or any(part in {".", ".."} for part in candidate.split("/")):
        return ""
    return candidate


class _CIReportInputs(TypedDict):
    repository: str
    commit_sha: str
    workflow_run_id: str
    scanner_version: str
    plugin_dir: str
    score: int | None
    grade: str | None
    max_severity: str | None
    severity_counts: Mapping[str, int]


@dataclass(frozen=True, slots=True)
class _PreparedCIReport:
    body: str
    audience: str


def _public_summary(inputs: _CIReportInputs) -> dict[str, object]:
    return {
        "schema": HOL_CI_REPORT_SCHEMA,
        "repository": inputs["repository"],
        "commit_sha": inputs["commit_sha"],
        "workflow_run_id": inputs["workflow_run_id"],
        "scanner_version": inputs["scanner_version"],
        "plugin_path": report_folder(inputs["plugin_dir"]),
        "score": inputs["score"],
        "grade": inputs["grade"],
        "max_severity": inputs["max_severity"],
        "findings": {severity: int(inputs["severity_counts"].get(severity, 0)) for severity in _SEVERITIES},
    }


def build_ci_report_body(**inputs: Unpack[_CIReportInputs]) -> str:
    """Compatibility report builder for standalone scanners and existing consumers."""
    return json.dumps(_public_summary(inputs), separators=(",", ":"), sort_keys=True)


def prepare_ci_report(**inputs: Unpack[_CIReportInputs]) -> _PreparedCIReport | None:
    """Prepare the report without handling credentials or starting any network request."""
    from .guard.mdm.runtime_request import runtime_answer

    summary = _public_summary(inputs)
    counts = summary["findings"]
    assert isinstance(counts, Mapping)
    numbers = (inputs["score"], *counts.values())
    wire = {key: value for key, value in summary.items() if key not in ("schema", "plugin_path")}
    wire.update(schema=_NATIVE_SCHEMA, plugin_dir=inputs["plugin_dir"])
    encoded = json.dumps(wire, ensure_ascii=True, separators=(",", ":"))
    if (
        len(encoded) > _NATIVE_LIMIT
        or any(value is not None and not -(2**63) <= value < 2**63 for value in numbers)
        or any(0xD800 <= ord(char) <= 0xDFFF for value in wire.values() if isinstance(value, str) for char in value)
    ):
        body = json.dumps(summary, separators=(",", ":"), sort_keys=True)
        return _PreparedCIReport(body, ci_report_audience(body))

    selected = False

    def dispatch() -> None:
        nonlocal selected
        selected = True

    reply = runtime_answer(
        _NATIVE_FEATURE,
        "scanner-ci-report",
        encoded,
        deadline=time.monotonic() + 4.0,
        output_limit=128 * 1024,
        on_dispatch=dispatch,
    )
    if reply is None and not selected:
        body = json.dumps(summary, separators=(",", ":"), sort_keys=True)
        return _PreparedCIReport(body, ci_report_audience(body))
    if reply is None or reply.keys() != {"schema", "body", "audience"} or reply["schema"] != _NATIVE_SCHEMA:
        return None
    body, audience = reply["body"], reply["audience"]
    if not isinstance(body, str) or not body.isascii() or not isinstance(audience, str):
        return None
    # The transport must never accept extra public fields, private paths, or
    # a token audience that does not describe the exact POST body.
    try:
        projected: object = json.loads(body, object_pairs_hook=_unique_report_fields)
    except ValueError:
        return None
    if (
        not isinstance(projected, dict)
        or projected != summary
        or type(projected.get("score")) is not type(inputs["score"])
        or audience != ci_report_audience(body)
    ):
        return None
    findings = projected.get("findings")
    if not isinstance(findings, dict) or any(type(count) is not int for count in findings.values()):
        return None
    return _PreparedCIReport(body, audience)


def _unique_report_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate CI report field")
    return result


def ci_report_audience(body: str) -> str:
    return HOL_CI_REPORT_AUDIENCE_PREFIX + hashlib.sha256(body.encode("utf-8")).hexdigest()


def _request_oidc_token(*, request_url: str, request_token: str, audience: str, opener: Opener) -> str:
    separator = "&" if urlsplit(request_url).query else "?"
    request = Request(
        f"{request_url}{separator}audience={quote(audience, safe='')}",
        headers={
            "Authorization": f"Bearer {request_token}",
            "Accept": "application/json",
        },
    )
    with opener(request, timeout=_TIMEOUT_SECONDS) as response:
        payload = json.loads(response.read().decode("utf-8"))
    token = payload.get("value") if isinstance(payload, dict) else None
    if not isinstance(token, str) or not token:
        raise RuntimeError("GitHub did not return an OIDC token")
    return token


def send_ci_report(
    body: str | _PreparedCIReport | None,
    *,
    request_url: str,
    request_token: str,
    endpoint: str = HOL_CI_REPORT_URL,
    opener: Opener = urlopen,
) -> str:
    """Send the report; return a one-line status for the log. Never raises."""
    if not request_url or not request_token:
        return "skipped: the job needs `permissions: id-token: write` to report to HOL"
    if body is None:
        return "not sent: native report unavailable"
    try:
        prepared = body if isinstance(body, _PreparedCIReport) else _PreparedCIReport(body, ci_report_audience(body))
        token = _request_oidc_token(
            request_url=request_url,
            request_token=request_token,
            audience=prepared.audience,
            opener=opener,
        )
        request = Request(
            endpoint,
            data=prepared.body.encode("utf-8"),
            method="POST",
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
        )
        with opener(request, timeout=_TIMEOUT_SECONDS) as response:
            receipt = json.loads(response.read().decode("utf-8") or "{}")
        listings = receipt.get("listings") if isinstance(receipt, dict) else None
        return f"sent ({listings} HOL listing(s) updated)" if isinstance(listings, int) else "sent"
    except HTTPError as error:
        return f"not sent: HOL answered {error.code}"
    except (URLError, OSError, HTTPException, RuntimeError, ValueError) as error:
        return f"not sent: {type(error).__name__}"


def publish_ci_report(
    *,
    request_url: str,
    request_token: str,
    opener: Opener = urlopen,
    **inputs: Unpack[_CIReportInputs],
) -> str:
    """Keep missing permission a skip before doing any local projection."""
    try:
        report = prepare_ci_report(**inputs) if request_url and request_token else None
    except (OSError, RuntimeError, ValueError):
        # Opt-in reporting must stay nonfatal if the runtime cannot start or
        # its reply is malformed. Nothing has requested a token yet.
        return "not sent: native report unavailable"
    return send_ci_report(report, request_url=request_url, request_token=request_token, opener=opener)
