from __future__ import annotations

import hashlib
import io
import json
import os
from http.client import BadStatusLine, IncompleteRead
from urllib.error import HTTPError, URLError
from urllib.request import Request

import pytest
from codex_plugin_scanner.guard.mdm import runtime_request

from codex_plugin_scanner.hol_ci_report import (
    HOL_CI_REPORT_URL,
    build_ci_report_body,
    ci_report_audience,
    prepare_ci_report,
    publish_ci_report,
    report_folder,
    send_ci_report,
)

SHA = "b" * 40


def _body(**overrides: object) -> str:
    values: dict[str, object] = {
        "repository": "acme/tool",
        "commit_sha": SHA,
        "workflow_run_id": "123",
        "scanner_version": "3.58.0",
        "plugin_dir": "./plugins/acme/",
        "score": 92,
        "grade": "A",
        "max_severity": "medium",
        "severity_counts": {"critical": 0, "high": 0, "medium": 2, "low": 1, "info": 4},
    }
    values.update(overrides)
    return build_ci_report_body(**values)  # type: ignore[arg-type]


class _Response(io.BytesIO):
    def __enter__(self) -> _Response:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()


class _Opener:
    def __init__(self, *responses: object) -> None:
        self.responses = list(responses)
        self.requests: list[object] = []

    def __call__(self, request: object, timeout: int) -> _Response:
        self.requests.append(request)
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return _Response(json.dumps(response).encode())


def test_body_holds_only_the_summary() -> None:
    payload = json.loads(_body())
    assert payload == {
        "schema": "hol.plugin-ci-report.v1",
        "repository": "acme/tool",
        "commit_sha": SHA,
        "workflow_run_id": "123",
        "scanner_version": "3.58.0",
        "plugin_path": "plugins/acme",
        "score": 92,
        "grade": "A",
        "max_severity": "medium",
        "findings": {"critical": 0, "high": 0, "medium": 2, "low": 1, "info": 4},
    }


@pytest.mark.parametrize(
    ("plugin_dir", "expected"),
    [
        (".", ""),
        ("", ""),
        ("plugins/a", "plugins/a"),
        ("plugins\\a", "plugins/a"),
        ("../x", ""),
        ("/abs", ""),
        ("a/$(x)", ""),
        ("\\\\server\\share\\plugin", ""),
        ("\\plugin", ""),
        ("C:\\work\\plugin", ""),
        ("c:plugin", ""),
    ],
)
def test_report_folder(plugin_dir: str, expected: str) -> None:
    assert report_folder(plugin_dir) == expected


def test_send_binds_the_token_audience_to_the_body() -> None:
    body = _body()
    opener = _Opener({"value": "oidc-token"}, {"listings": 1})
    status = send_ci_report(
        body, request_url="https://token.example/req?api-version=2", request_token="rt", opener=opener
    )
    assert status == "sent (1 HOL listing(s) updated)"
    token_request, post = opener.requests
    digest = hashlib.sha256(body.encode()).hexdigest()
    assert token_request.full_url.endswith(f"&audience=hol-plugin-ci-report%3A{digest}")  # type: ignore[attr-defined]
    assert ci_report_audience(body) == f"hol-plugin-ci-report:{digest}"
    assert post.full_url == HOL_CI_REPORT_URL  # type: ignore[attr-defined]
    assert post.data == body.encode()  # type: ignore[attr-defined]
    assert post.get_header("Authorization") == "Bearer oidc-token"  # type: ignore[attr-defined]


def test_send_skips_without_id_token_permission() -> None:
    opener = _Opener()
    assert "id-token: write" in send_ci_report(_body(), request_url="", request_token="", opener=opener)
    assert opener.requests == []


@pytest.mark.parametrize(
    "failure",
    [
        HTTPError(HOL_CI_REPORT_URL, 429, "slow", {}, None),  # type: ignore[arg-type]
        URLError("offline"),
        TimeoutError(),
        IncompleteRead(b"{"),
        BadStatusLine("garbled"),
    ],
)
def test_send_never_raises(failure: Exception) -> None:
    opener = _Opener({"value": "oidc-token"}, failure)
    assert send_ci_report(
        _body(), request_url="https://token.example/req", request_token="rt", opener=opener
    ).startswith("not sent")


def test_send_handles_a_missing_token() -> None:
    opener = _Opener({"count": 1})
    assert send_ci_report(_body(), request_url="https://token.example/req", request_token="rt", opener=opener) == (
        "not sent: RuntimeError"
    )


def _prepare_sample():
    return prepare_ci_report(
        repository="acme/tool",
        commit_sha=SHA,
        workflow_run_id="123",
        scanner_version="3.58.0",
        plugin_dir="./plugins/acme/",
        score=92,
        grade="A",
        max_severity="medium",
        severity_counts={"critical": 0, "high": 0, "medium": 2, "low": 1, "info": 4},
    )


def test_prepared_report_sends_the_exact_projected_bytes(monkeypatch: pytest.MonkeyPatch) -> None:
    expected = _body()

    def answer(_feature, command, encoded, *, on_dispatch, **_options):
        assert command == "scanner-ci-report"
        assert set(json.loads(encoded)) == {
            "schema",
            "repository",
            "commit_sha",
            "workflow_run_id",
            "scanner_version",
            "plugin_dir",
            "score",
            "grade",
            "max_severity",
            "findings",
        }
        on_dispatch()
        return {
            "schema": "guard.scanner-ci-report.v1",
            "body": expected,
            "audience": ci_report_audience(expected),
        }

    monkeypatch.setattr(runtime_request, "runtime_answer", answer)
    report = _prepare_sample()
    assert report is not None and report.body == expected
    opener = _Opener({"value": "fixture-token"}, {"listings": 1})
    assert send_ci_report(
        report,
        request_url="https://example.invalid/token",
        request_token="fixture",
        opener=opener,
    ).startswith("sent")
    post = opener.requests[1]
    assert isinstance(post, Request) and post.data == expected.encode()


def test_selected_runtime_refusal_does_not_use_the_legacy_report(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuses(*_args, on_dispatch, **_kwargs):
        on_dispatch()
        return None

    monkeypatch.setattr(runtime_request, "runtime_answer", refuses)
    report = _prepare_sample()
    assert report is None
    opener = _Opener()
    assert (
        send_ci_report(
            report,
            request_url="https://example.invalid/token",
            request_token="fixture",
            opener=opener,
        )
        == "not sent: native report unavailable"
    )
    assert not opener.requests


def test_missing_native_feature_preserves_the_report(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runtime_request, "runtime_answer", lambda *_args, **_kwargs: None)
    report = _prepare_sample()
    assert report is not None and report.body == _body()


@pytest.mark.parametrize("malformed", ["private-path", "wrong-audience", "duplicate-field", "additional-field"])
def test_untrusted_native_report_does_not_request_a_token(monkeypatch: pytest.MonkeyPatch, malformed: str) -> None:
    expected = _body()
    payload = json.loads(expected)
    if malformed == "private-path":
        payload["plugin_path"] = "/fixture/private"
    if malformed == "additional-field":
        payload["private_metadata"] = "fixture"
    body = json.dumps(payload, separators=(",", ":"))
    if malformed == "duplicate-field":
        body = '{"repository":"acme/tool",' + body[1:]
    audience = ci_report_audience(expected if malformed == "wrong-audience" else body)
    if malformed == "wrong-audience":
        audience += "-fixture"

    def answer(*_args, on_dispatch, **_options):
        on_dispatch()
        return {"schema": "guard.scanner-ci-report.v1", "body": body, "audience": audience}

    monkeypatch.setattr(runtime_request, "runtime_answer", answer)
    report = _prepare_sample()
    assert report is None
    opener = _Opener()
    assert (
        send_ci_report(
            report,
            request_url="https://example.invalid/token",
            request_token="fixture",
            opener=opener,
        )
        == "not sent: native report unavailable"
    )
    assert opener.requests == []


def test_missing_permission_skips_projection(monkeypatch: pytest.MonkeyPatch) -> None:
    def unexpected(*_args, **_options):
        pytest.fail("no native projection should launch without permission to report")

    monkeypatch.setattr(runtime_request, "runtime_answer", unexpected)
    assert "id-token: write" in publish_ci_report(
        request_url="",
        request_token="",
        repository="acme/tool",
        commit_sha=SHA,
        workflow_run_id="123",
        scanner_version="3.58.0",
        plugin_dir="./plugins/acme/",
        score=92,
        grade="A",
        max_severity="medium",
        severity_counts={},
    )


def test_matching_installed_runtime_preserves_the_report(monkeypatch: pytest.MonkeyPatch) -> None:
    feature = "native-scanner-ci-report-v1"
    if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
        assert runtime_request.runtime_offers(feature), "installed native CI report operation is required"
    elif not runtime_request.runtime_offers(feature):
        pytest.skip("the matching native report operation is not installed")
    expected = _body()
    original = runtime_request.runtime_answer
    observed: list[str] = []

    def observe(feature, command, payload, **options):
        answer = original(feature, command, payload, **options)
        assert answer is not None, "an installed report must not silently fall back"
        observed.append(command)
        return answer

    monkeypatch.setattr(runtime_request, "runtime_answer", observe)
    prepared = _prepare_sample()
    assert prepared is not None and prepared.body == expected and prepared.audience == ci_report_audience(expected)
    assert observed == ["scanner-ci-report"]


def test_projection_startup_failure_stays_nonfatal(monkeypatch: pytest.MonkeyPatch) -> None:
    def unavailable(*_args, **_options):
        raise OSError("fixture runtime unavailable")

    monkeypatch.setattr(runtime_request, "runtime_answer", unavailable)
    opener = _Opener()
    assert (
        publish_ci_report(
            request_url="https://example.invalid/token",
            request_token="fixture",
            opener=opener,
            repository="acme/tool",
            commit_sha=SHA,
            workflow_run_id="123",
            scanner_version="3.58.0",
            plugin_dir="./plugins/acme/",
            score=92,
            grade="A",
            max_severity="medium",
            severity_counts={},
        )
        == "not sent: native report unavailable"
    )
    assert opener.requests == []
