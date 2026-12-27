"""``hol-guard plugin stats``: key handling, HOL's answers and the printed numbers."""

from __future__ import annotations

import contextlib
import io
import json
import urllib.error
import urllib.request
from collections.abc import Mapping
from email.message import Message
from typing import Any, cast

import pytest

from codex_plugin_scanner import cli as guard_cli
from codex_plugin_scanner.guard.mdm.runtime_request import RequestWithFeatures
from codex_plugin_scanner.guard.plugin_kit import stats

STATS: dict[str, Any] = {
    "apiVersion": "v1",
    "plugin": "acme/toolgate",
    "generatedAt": "2026-10-26T12:00:00.000Z",
    "listing": {
        "window": {"from": "2026-09-29T00:00:00.000Z", "to": "2026-10-26T12:00:00.000Z", "days": 28},
        "measured": True,
        "views": 1380,
        "uniqueVisitors": 210,
        "installClicks": 33,
    },
    "attestedInstalls": {
        "week": "2026-W43",
        "minMachines": 5,
        "machines": 41,
        "viaGuard": 12,
        "byRuntime": [{"runtime": "claude-code", "machines": 30}],
    },
}


class Reply:
    def __init__(self, body: bytes) -> None:
        self.body = body

    def __enter__(self) -> Reply:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def read(self, limit: int) -> bytes:
        return self.body[:limit]


def run(argv: list[str], monkeypatch: pytest.MonkeyPatch) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    monkeypatch.setattr(guard_cli.sys, "argv", ["hol-guard"])
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = guard_cli.main(argv)
    return code, out.getvalue(), err.getvalue()


@pytest.fixture
def requests(monkeypatch: pytest.MonkeyPatch) -> list[urllib.request.Request]:
    sent: list[urllib.request.Request] = []

    def answer(request: urllib.request.Request, timeout: float) -> Reply:
        sent.append(request)
        return Reply(json.dumps(STATS).encode())

    monkeypatch.setattr(stats, "managed_urlopen", answer)
    monkeypatch.setenv("HOL_API_KEY", "holp_abc.secret")
    return sent


def test_stats_prints_each_number_with_its_window(
    requests: list[urllib.request.Request], monkeypatch: pytest.MonkeyPatch
) -> None:
    code, out, _ = run(["plugin", "stats", "acme/toolgate"], monkeypatch)
    assert code == 0
    assert out.splitlines() == [
        "acme/toolgate",
        "",
        "Listing, last 28 days (2026-09-29 to 2026-10-26 UTC)",
        "  views            1,380",
        "  unique visitors  210",
        "  install clicks   33",
        "",
        "Attested installs, week 2026-W43 (counts under 5 machines are withheld)",
        "  machines         41",
        "  via hol-guard    12",
        "  claude-code      30",
    ]
    request = requests[0]
    assert request.full_url == "https://hol.org/api/v1/guard/plugins/acme%2Ftoolgate/stats"
    assert request.get_header("Authorization") == "Bearer holp_abc.secret"


def test_stats_json_prints_hols_answer(requests: list[urllib.request.Request], monkeypatch: pytest.MonkeyPatch) -> None:
    code, out, _ = run(["plugin", "stats", "acme/toolgate", "--json"], monkeypatch)
    assert code == 0
    assert json.loads(out) == STATS


def test_stats_says_unknown_rather_than_zero() -> None:
    lines = stats.render_stats(
        {
            **STATS,
            "listing": {**STATS["listing"], "measured": False, "views": None},
            "attestedInstalls": {
                **STATS["attestedInstalls"],
                "machines": None,
                "viaGuard": None,
                "byRuntime": [{"runtime": "codex", "machines": None}],
            },
        }
    )
    assert "  not measured yet" in lines
    assert "  machines         under 5" in lines
    assert "  via hol-guard    under 5" in lines
    assert "  codex            under 5" in lines
    assert stats.render_stats({**STATS, "attestedInstalls": None})[-1] == "Attested installs: none reported yet"


def test_stats_needs_a_key_and_sends_nothing_without_one(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("HOL_API_KEY", raising=False)
    monkeypatch.setattr(stats, "managed_urlopen", lambda *args, **kwargs: pytest.fail("sent a request"))
    code, out, err = run(["plugin", "stats", "acme/toolgate"], monkeypatch)
    assert code == 2
    assert out == ""
    assert "Set HOL_API_KEY" in err


@pytest.mark.parametrize(
    ("status", "message"),
    [
        (401, "Create a new one under Stats in your terminal at https://hol.org/guard/plugins"),
        (403, "does not own acme/toolgate"),
        (503, "HTTP 503"),
    ],
)
def test_stats_explains_refusals_without_echoing_the_key(
    monkeypatch: pytest.MonkeyPatch, status: int, message: str
) -> None:
    def refuse(request: urllib.request.Request, timeout: float) -> Reply:
        raise urllib.error.HTTPError(request.full_url, status, "refused", Message(), None)

    monkeypatch.setattr(stats, "managed_urlopen", refuse)
    monkeypatch.setenv("HOL_API_KEY", "holp_abc.secret")
    code, _, err = run(["plugin", "stats", "acme/toolgate"], monkeypatch)
    assert code == 2
    assert message in err
    assert "holp_abc" not in err


def test_stats_rejects_an_unexpected_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(stats, "managed_urlopen", lambda *args, **kwargs: Reply(b'{"apiVersion":"v2"}'))
    monkeypatch.setenv("HOL_API_KEY", "holp_abc.secret")
    code, _, err = run(["plugin", "stats", "acme/toolgate"], monkeypatch)
    assert code == 2
    assert "expected shape" in err


def test_stats_tolerates_a_malformed_runtime_breakdown(monkeypatch: pytest.MonkeyPatch) -> None:
    body = json.dumps({**STATS, "attestedInstalls": {**STATS["attestedInstalls"], "byRuntime": 1}}).encode()
    monkeypatch.setattr(stats, "managed_urlopen", lambda *args, **kwargs: Reply(body))
    monkeypatch.setenv("HOL_API_KEY", "holp_abc.secret")
    code, out, err = run(["plugin", "stats", "acme/toolgate"], monkeypatch)
    assert code == 0
    assert "machines" in out
    assert "Traceback" not in err


def test_stats_reads_the_key_only_from_the_environment_and_never_prints_it(
    requests: list[urllib.request.Request], monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(SystemExit):
        run(["plugin", "stats", "acme/toolgate", "--key", "holp_abc.secret"], monkeypatch)
    for extra in ([], ["--json"]):
        code, out, err = run(["plugin", "stats", "acme/toolgate", *extra], monkeypatch)
        assert code == 0
        assert "holp_abc" not in out + err
    assert all("holp_abc" not in request.full_url for request in requests)


def test_native_stats_keeps_transport_policy_and_key_at_the_http_boundary(
    requests: list[urllib.request.Request], monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[Mapping[str, object]] = []
    schema = "guard.plugin-stats-report.v1"

    def native(
        feature: str, command: str, request: Mapping[str, object] | RequestWithFeatures, **kwargs: object
    ) -> dict[str, object]:
        assert feature == "plugin-kit-v1"
        assert command == "plugin-stats-report"
        assert "environment_keys" not in kwargs
        wire = (
            request.build(("native-plugin-stats-report-v1",)) if isinstance(request, RequestWithFeatures) else request
        )
        assert isinstance(wire, Mapping)
        assert "holp_abc" not in json.dumps(wire)
        calls.append(wire)
        action = wire["action"]
        assert isinstance(action, Mapping)
        if action["kind"] == "prepare":
            assert wire == {"schema": schema, "action": {"kind": "prepare", "slug": "acme/toolgate", "has_key": True}}
            return {
                "schema": schema,
                "result": "request",
                "url": "https://hol.org/api/v1/guard/plugins/acme%2Ftoolgate/stats",
                "max_bytes": 65536,
                "timeout_seconds": 20,
            }
        assert action["json"] is True
        reply = action["reply"]
        assert isinstance(reply, Mapping)
        encoded = reply["hex"]
        assert isinstance(encoded, str)
        assert json.loads(bytes.fromhex(encoded)) == STATS
        return {"schema": schema, "result": "report", "body": '{"native_report": true}\n'}

    monkeypatch.setattr(stats, "runtime_answer", native)
    code, out, err = run(["plugin", "stats", "acme/toolgate", "--json"], monkeypatch)
    assert (code, out, err) == (0, '{"native_report": true}\n', "")
    assert len(calls) == 2 and len(requests) == 1
    assert requests[0].get_header("Authorization") == "Bearer holp_abc.secret"


def test_native_stats_will_not_send_a_key_to_an_unexpected_destination(
    requests: list[urllib.request.Request], monkeypatch: pytest.MonkeyPatch
) -> None:
    def native(_feature: str, _command: str, request: RequestWithFeatures, **_kwargs: object) -> dict[str, object]:
        assert request.build(("native-plugin-stats-report-v1",)) is not None
        return {
            "schema": "guard.plugin-stats-report.v1",
            "result": "request",
            "url": "https://example.invalid/stats",
            "max_bytes": 65536,
            "timeout_seconds": 20,
        }

    monkeypatch.setattr(stats, "runtime_answer", native)
    code, out, err = run(["plugin", "stats", "acme/toolgate"], monkeypatch)
    assert code == 2 and out == "" and requests == []
    assert "could not prepare" in err and "holp_abc" not in err


@pytest.mark.parametrize("as_json", [False, True])
def test_matching_native_stats_reports_the_same_content(
    requests: list[urllib.request.Request], monkeypatch: pytest.MonkeyPatch, as_json: bool
) -> None:
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers

    if not runtime_offers("native-plugin-stats-report-v1"):
        pytest.skip("matching native listing report is not installed")
    expected = (json.dumps(STATS, indent=2, sort_keys=True) if as_json else "\n".join(stats.render_stats(STATS))) + "\n"
    monkeypatch.setattr(
        stats, "_legacy_render", lambda *args, **kwargs: pytest.fail("matching runtime used legacy stats")
    )
    code, out, err = run(["plugin", "stats", "acme/toolgate", *(["--json"] if as_json else [])], monkeypatch)
    assert (code, out, err) == (0, expected, "")
    assert len(requests) == 1


@pytest.mark.parametrize("compatibility", [None, "output_limit", "python_compatibility", "unknown"])
def test_native_stats_does_not_repeat_the_http_request_after_reporting(
    requests: list[urllib.request.Request], monkeypatch: pytest.MonkeyPatch, compatibility: str | None
) -> None:
    schema = "guard.plugin-stats-report.v1"

    def native(
        _feature: str, _command: str, request: Mapping[str, object] | RequestWithFeatures, **_kwargs: object
    ) -> dict[str, object] | None:
        if isinstance(request, RequestWithFeatures):
            assert request.build(("native-plugin-stats-report-v1",)) is not None
            return {
                "schema": schema,
                "result": "request",
                "url": "https://hol.org/api/v1/guard/plugins/acme%2Ftoolgate/stats",
                "max_bytes": 65536,
                "timeout_seconds": 20,
            }
        return {"schema": schema, "result": compatibility} if compatibility is not None else None

    monkeypatch.setattr(stats, "runtime_answer", native)
    code, out, err = run(["plugin", "stats", "acme/toolgate", "--json"], monkeypatch)
    assert len(requests) == 1
    if compatibility in ("output_limit", "python_compatibility"):
        assert (code, json.loads(out), err) == (0, STATS, "")
    else:
        assert code == 2 and out == "" and "could not prepare" in err


def test_legacy_wide_terminal_report_emits_lines_individually() -> None:
    rows: list[dict[str, object]] = [{} for _ in range(75)]
    data: dict[str, object] = {"attestedInstalls": {"minMachines": "x" * 32_000, "byRuntime": rows}}
    line_count = 0
    byte_count = 0

    def emit(text: str) -> None:
        nonlocal line_count, byte_count
        assert len(text) < 33_000 and text.endswith("\n") and text.count("\n") == 1
        line_count += 1
        byte_count += len(text)

    stats._legacy_render(data, as_json=False, emit=emit)
    assert line_count == 82
    assert byte_count > 2 * 1024 * 1024


def test_legacy_extreme_nesting_reports_a_controlled_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def recurse(_data: bytes) -> object:
        raise RecursionError("test interpreter recursion limit")

    monkeypatch.setattr(json, "loads", recurse)
    payload = b'{"apiVersion":"v1"}'
    with pytest.raises(stats.PluginStatsError, match="not valid JSON"):
        _ = stats._legacy_parse("acme/toolgate", payload)


@pytest.mark.parametrize(
    ("body", "as_json"),
    [
        (b'{"apiVersion":"v1","plugin":["\\u2028"]}', False),
        (b'{"apiVersion":"v1","extra":{"\\udb80\\udc00":1,"\\ud800":2}}', True),
        (b'{"apiVersion":"v1","extra":"' + bytes.fromhex("eda080") + b'"}', True),
        ('{"apiVersion":"v1","extra":"\ud800"}'.encode("utf-16", "surrogatepass"), True),
        (b'{"apiVersion":"v1","extra":' + b"[" * 910 + b"0" + b"]" * 910 + b"}", False),
    ],
    ids=["nested-text", "distinct-unicode-keys", "utf8-surrogatepass", "utf16-surrogatepass", "deep-text"],
)
def test_matching_native_stats_preserves_legacy_format_at_explicit_limits(
    requests: list[urllib.request.Request],
    monkeypatch: pytest.MonkeyPatch,
    body: bytes,
    as_json: bool,
) -> None:
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers

    if not runtime_offers("native-plugin-stats-report-v1"):
        pytest.skip("matching native listing report is not installed")

    def transport(request: urllib.request.Request, *, timeout: float) -> Reply:
        assert request.get_header("Authorization") == "Bearer holp_abc.secret"
        assert timeout == 20
        requests.append(request)
        return Reply(body)

    monkeypatch.setattr(stats, "managed_urlopen", transport)
    data = cast("Mapping[str, object]", json.loads(body))
    expected = (json.dumps(data, indent=2, sort_keys=True) if as_json else "\n".join(stats.render_stats(data))) + "\n"
    code, out, err = run(["plugin", "stats", "acme/toolgate", *(["--json"] if as_json else [])], monkeypatch)
    assert (code, out, err) == (0, expected, "")
    assert [request.full_url for request in requests] == ["https://hol.org/api/v1/guard/plugins/acme%2Ftoolgate/stats"]
