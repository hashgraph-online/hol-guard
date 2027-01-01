import gzip
import json
from pathlib import Path

import pytest
from codex_plugin_scanner.mcp_stdio_protocol import _McpDiscoveryPages
from codex_plugin_scanner.native_mcp_discovery_compat import PassiveHistory, deep_json

PROTOCOL = "2026-07-28"


def fixture():
    rows = json.loads(
        gzip.decompress(
            (Path(__file__).resolve().parents[1] / "rust/crates/guard-runtime/hol-mcp-skill-pages.json.gz").read_bytes()
        )
    )
    first = rows[0]
    return first["skill_uri"], first["advances"][0]["stdout"].encode()


def deep_observation(previous):
    extra = (
        b'{"jsonrpc":"2.0","method":"notifications/progress","params":{"fixture":'
        + b"[" * 160
        + b"null"
        + b"]" * 160
        + b"}}\n"
    )
    return previous + extra


def test_deep_capture_migrates_only_parser_state_without_returning_old_output():
    uri, first = fixture()
    prior = _McpDiscoveryPages(PROTOCOL, skill_uri=uri)
    issued = prior.advance(first)
    history = PassiveHistory()
    history.remember(first, issued)
    deep = deep_observation(first)
    assert deep_json(deep)
    expected = prior.advance(deep)
    result = history.transition(deep, PROTOCOL, uri)
    assert result is not None
    pages, next_frames = result
    assert next_frames == expected
    assert pages.sent_ids == prior.sent_ids
    assert pages.requests == prior.requests


def test_unverified_history_refuses_different_prefix_or_frame():
    uri, first = fixture()
    prior = _McpDiscoveryPages(PROTOCOL, skill_uri=uri)
    issued = prior.advance(first)
    history = PassiveHistory()
    history.remember(first, (issued[0] + b"fixture", issued[1]))
    with pytest.raises(ValueError, match="disagrees"):
        history.transition(deep_observation(first), PROTOCOL, uri)
    history = PassiveHistory()
    history.remember(first, issued)
    changed = first.replace(b'"ttlMs":10', b'"ttlMs":11')
    assert changed != first
    with pytest.raises(ValueError, match="changed"):
        history.transition(deep_observation(changed), PROTOCOL, uri)


def test_depth_signal_does_not_count_brackets_inside_string():
    assert not deep_json(json.dumps({"fixture": "[" * 300}).encode())
    assert deep_json(b"[" * 150 + b"null" + b"]" * 150)


def test_incremental_depth_and_bound_capture_prefix():
    from codex_plugin_scanner.native_mcp_discovery_compat import CaptureBinding, DepthCursor

    raw = json.dumps({"fixture": '\\"' + "[" * 200}).encode() + b"\n" + b"[" * 150 + b"null" + b"]" * 150
    cursor = DepthCursor()
    for size in range(len(raw) + 1):
        assert cursor.inspect(raw[:size]) == deep_json(raw[:size])
    binding = CaptureBinding()
    binding.observe(b"fixture")
    binding.observe(b"fixture-more")
    with pytest.raises(ValueError, match="changed"):
        binding.observe(b"fixture-bad")
    with pytest.raises(ValueError, match="changed"):
        binding.observe(b"fixture")


def test_history_cost_limit_never_replays_partial_observations(monkeypatch):
    from codex_plugin_scanner import native_mcp_discovery_compat as compat

    uri, initial = fixture()
    prior = _McpDiscoveryPages(PROTOCOL, skill_uri=uri)
    issued = prior.advance(initial)
    history = PassiveHistory()
    monkeypatch.setattr(compat, "MAX_REPLAY_BYTES", len(initial) * 2 - 1)
    history.remember(initial, issued)
    assert history.available and len(history.observations) == 1
    history.remember(initial, (b"", False))
    assert not history.available and not history.observations
    assert history.transition(deep_observation(initial), PROTOCOL, uri) is None
    history.remember(initial, issued)
    assert not history.observations


@pytest.mark.parametrize("separator", [b"\r\n", b"\n"])
def test_depth_tracking_ignores_framing_headers_and_preserves_partial_body(separator):
    from codex_plugin_scanner.native_mcp_discovery_compat import DepthCursor

    uri, first = fixture()

    def framed(body):
        return b"Content-Length: " + str(len(body)).encode() + separator + b'X-Fixture: "' + separator * 2 + body

    first = framed(first)
    prior = _McpDiscoveryPages(PROTOCOL, skill_uri=uri)
    issued = prior.advance(first)
    history = PassiveHistory()
    history.remember(first, issued)
    body = deep_observation(b"").strip()
    capture = first + framed(body)
    cursor = DepthCursor()
    for size in range(len(capture) + 1):
        assert cursor.inspect(capture[:size]) == deep_json(capture[:size])
    assert not deep_json(first) and cursor.deep
    expected = prior.advance(capture)
    restored = history.transition(capture, PROTOCOL, uri)
    assert restored is not None and restored[1] == expected


def test_historical_unicode_whitespace_before_deep_raw_json_is_preserved():
    uri, first = fixture()
    prior = _McpDiscoveryPages(PROTOCOL, skill_uri=uri)
    issued = prior.advance(first)
    history = PassiveHistory()
    history.remember(first, issued)
    capture = first + "\u00a0".encode() + deep_observation(b"")
    expected = prior.advance(capture)
    restored = history.transition(capture, PROTOCOL, uri)
    assert restored is not None and restored[1] == expected
