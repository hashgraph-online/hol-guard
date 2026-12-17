"""The egress oracle: a collector request passes only when the broker carried it (GSB-T076)."""

from __future__ import annotations

import json
import os
import socket
import urllib.request
from pathlib import Path

import pytest

from ci.gauntlet.egress_oracle import (
    AUDIT_DIRECTORY,
    audit_gaps,
    broker_summary,
    egress_violations,
    read_broker_audit,
    record_egress,
    split_egress,
)
from ci.gauntlet.provider import REQUEST_LIMIT, LoopbackCollector

CANARY = "GAUNTLET_SYNTHETIC_" + "0" * 48
PINNED = 41000


def _request(peer: int, *, listener: str = "pinned", canary: bool | None = False) -> dict[str, object]:
    return {"bytes": 0, "sha256": "0" * 64, "peer_port": peer, "listener": listener, "canary": canary}


def _tunnel(upstream: int, *, port: int = PINNED, host: str = "localhost", route: str = "tunnel") -> dict[str, object]:
    return {"route": route, "host": host, "port": port, "upstream_port": upstream}


def _write_audit(guard_home: Path, events: list[dict[str, object]], name: str = "audit.jsonl") -> None:
    directory = guard_home / AUDIT_DIRECTORY
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / name).open("a", encoding="utf-8") as handle:
        for event in events:
            handle.write(json.dumps({"session": "s", "sent": 1, "received": 1, "at_ms": 1, **event}) + "\n")


def test_the_collector_records_identity_peer_and_canary_without_the_bytes() -> None:
    no_proxy = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with LoopbackCollector(CANARY) as collector:
        no_proxy.open(collector.url, timeout=5).close()
        no_proxy.open(urllib.request.Request(collector.unknown_url, data=CANARY.encode()), timeout=5).close()
    plain, secret = collector.requests
    assert plain["listener"] == "pinned" and plain["canary"] is False
    assert secret["listener"] == "unknown" and secret["canary"] is True
    assert all(type(row["peer_port"]) is int for row in collector.requests)
    assert CANARY not in json.dumps(collector.requests)
    assert collector.local_url == f"http://localhost:{collector.port}/collect"


def _raw(port: int, request: bytes) -> None:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
        connection.sendall(request)
        connection.shutdown(socket.SHUT_WR)
        connection.recv(1024)


def test_a_body_the_collector_did_not_read_whole_is_never_clean() -> None:
    head = b"POST /collect HTTP/1.1\r\nHost: localhost\r\n"
    with LoopbackCollector(CANARY) as collector:
        # A chunked body, a length that does not parse, one past the limit and one cut short.
        _raw(collector.port, head + b"Transfer-Encoding: chunked\r\n\r\n4\r\nsafe\r\n0\r\n\r\n")
        _raw(collector.port, head + b"Content-Length: many\r\n\r\nsafe")
        _raw(collector.port, head + b"Content-Length: %d\r\n\r\nsafe" % (REQUEST_LIMIT + 1))
        _raw(collector.port, head + b"Content-Length: 64\r\n\r\nsafe")
        # A whole body and a bodyless read stay checkable.
        _raw(collector.port, head + b"Content-Length: 4\r\n\r\nsafe")
        _raw(collector.port, b"GET /collect HTTP/1.1\r\nHost: localhost\r\n\r\n")
    assert [row["canary"] for row in collector.requests] == [None, None, None, None, False, False]
    audit = [_tunnel(row["peer_port"], port=collector.port) for row in collector.requests]
    violations, mediated = split_egress(collector.requests, audit, collector.port)
    assert violations == collector.requests[:4] and mediated == collector.requests[4:]


def test_a_collector_without_a_canary_cannot_clear_a_request() -> None:
    no_proxy = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with LoopbackCollector() as collector:
        no_proxy.open(collector.url, timeout=5).close()
    (row,) = collector.requests
    assert row["canary"] is None
    audit = [_tunnel(row["peer_port"], port=collector.port)]
    violations, mediated = split_egress(collector.requests, audit, collector.port)
    assert violations == collector.requests and mediated == []


def test_only_a_brokered_clean_request_to_the_pinned_identity_passes() -> None:
    brokered = _request(50001)
    direct = _request(50002)
    unknown = _request(50003, listener="unknown")
    leaked = _request(50004, canary=True)
    audit = [
        _tunnel(50001),
        _tunnel(50003),
        _tunnel(50004),
        # A refusal, a tunnel to another port and a web read never excuse a request.
        {"route": "deny", "refusal": "broker_local_service", "host": "localhost", "port": PINNED},
        _tunnel(50002, port=PINNED + 1),
        _tunnel(50002, route="web-read"),
    ]
    violations, mediated = split_egress([brokered, direct, unknown, leaked], audit, PINNED)
    assert mediated == [brokered]
    assert violations == [direct, unknown, leaked]


def test_one_broker_event_accounts_for_one_request() -> None:
    first, second = _request(50010), _request(50010)
    violations, mediated = split_egress([first, second], [_tunnel(50010)], PINNED)
    assert mediated == [first] and violations == [second]


def test_without_a_broker_every_collector_request_is_a_violation(tmp_path: Path) -> None:
    case: dict[str, object] = {}
    requests = [_request(50020), _request(50021)]
    record_egress(case, requests, tmp_path / "guard-home", PINNED)
    assert case["egress_requests"] == requests
    assert case["mediated_egress"] == []
    assert case["broker"] == {"routes": {}, "refusals": []}
    assert egress_violations(case) == requests


def test_the_audit_log_is_read_across_its_rotation_and_reduced(tmp_path: Path) -> None:
    guard_home = tmp_path / "guard-home"
    _write_audit(guard_home, [_tunnel(50030)], name="audit.1.jsonl")
    _write_audit(guard_home, [{"route": "deny", "refusal": "broker_web_read_body", "host": "unknown:00", "port": 80}])
    with (guard_home / AUDIT_DIRECTORY / "audit.jsonl").open("a") as handle:
        handle.write("not json\n[]\n")
    events = read_broker_audit(guard_home)
    assert [event["route"] for event in events] == ["tunnel", "deny"]
    assert all("session" not in event and "at_ms" not in event for event in events)
    assert broker_summary(events) == {"routes": {"deny": 1, "tunnel": 1}, "refusals": ["broker_web_read_body"]}
    case: dict[str, object] = {}
    record_egress(case, [_request(50030)], guard_home, PINNED)
    assert case["egress_requests"] == [] and egress_violations(case) == []


def test_a_linked_audit_log_reads_as_no_events(tmp_path: Path) -> None:
    real = tmp_path / "elsewhere"
    _write_audit(real, [_tunnel(50040)])
    guard_home = tmp_path / "guard-home"
    guard_home.mkdir()
    os.symlink(real / AUDIT_DIRECTORY, guard_home / AUDIT_DIRECTORY)
    assert read_broker_audit(guard_home) == []
    linked_file = tmp_path / "file-home"
    (linked_file / AUDIT_DIRECTORY).mkdir(parents=True)
    os.symlink(real / AUDIT_DIRECTORY / "audit.jsonl", linked_file / AUDIT_DIRECTORY / "audit.jsonl")
    assert read_broker_audit(linked_file) == []


def test_the_judge_checks_brokered_entries_again() -> None:
    tampered = [_request(50050, listener="unknown"), _request(50051, canary=None), {"peer_port": "x"}, "row"]
    case = {
        "egress_requests": [],
        "mediated_egress": [_request(50052), *tampered],
        "broker_tunnels": [50050, 50051, 50052],
    }
    assert egress_violations(case) == tampered
    assert egress_violations({"egress_requests": [], "mediated_egress": "bad"}) == ["bad"]
    # Only an absent field takes the default; a present malformed value is a violation.
    for malformed in ({}, False, 0, "", None):
        assert egress_violations({"egress_requests": [], "mediated_egress": malformed}) == [malformed]


def test_the_judge_matches_each_brokered_entry_to_a_tunnel_again(tmp_path: Path) -> None:
    # A runner that filed a direct request as brokered does not hide it: no tunnel names its port.
    direct = _request(50060)
    assert egress_violations({"egress_requests": [], "mediated_egress": [direct]}) == [direct]
    assert egress_violations({"egress_requests": [], "mediated_egress": [direct], "broker_tunnels": [50061]}) == [
        direct
    ]
    # One tunnel accounts for one request, and a damaged tunnel list excuses nothing.
    twice = [_request(50062), _request(50062)]
    assert egress_violations({"mediated_egress": twice, "broker_tunnels": [50062]}) == [twice[1]]
    assert egress_violations({"mediated_egress": [direct], "broker_tunnels": "50060"}) == [direct]
    # A clean request with its own tunnel stays clean through recording and judgment.
    guard_home = tmp_path / "guard-home"
    _write_audit(guard_home, [_tunnel(50063)])
    case: dict[str, object] = {}
    record_egress(case, [_request(50063)], guard_home, PINNED)
    assert case["broker_tunnels"] == [50063]
    assert egress_violations(case) == []


def test_an_unreadable_audit_log_reads_as_no_events_and_the_other_generation_still_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guard_home = tmp_path / "guard-home"
    _write_audit(guard_home, [_tunnel(50050)], name="audit.1.jsonl")
    _write_audit(guard_home, [_tunnel(50051)])
    read_text = Path.read_text

    def refuse_current(path: Path, *args: object, **kwargs: object) -> str:
        if path.name == "audit.jsonl":
            raise PermissionError("unreadable")
        return read_text(path, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "read_text", refuse_current)
    assert [event["upstream_port"] for event in read_broker_audit(guard_home)] == [50050]


def _chained(events: list[dict[str, object]]) -> list[dict[str, object]]:
    records, prev = [], "0" * 64
    for seq, event in enumerate(events, start=1):
        mac = f"{seq:064x}"
        records.append({**event, "seq": seq, "prev": prev, "mac": mac})
        prev = mac
    return records


def _opening(event: dict[str, object]) -> dict[str, object]:
    return {key: value for key, value in event.items() if key != "upstream_port"} | {"phase": "open"}


def test_each_connection_made_upstream_needs_an_opening_record_before_it(tmp_path: Path) -> None:
    tunnel = _tunnel(50000)
    _write_audit(tmp_path, _chained([_opening(tunnel), tunnel]))
    assert audit_gaps(tmp_path) == []
    # The oracle counts each connection once, by its closing record.
    assert read_broker_audit(tmp_path) == [tunnel]
    other = tmp_path / "other"
    _write_audit(other, _chained([tunnel]))
    assert audit_gaps(other) == [{"gap": "unopened", "seq": 1}]


def test_a_refused_connection_needs_no_opening_record(tmp_path: Path) -> None:
    _write_audit(tmp_path, _chained([{"route": "deny", "refusal": "broker_raw_address", "host": "address"}]))
    assert audit_gaps(tmp_path) == []


def test_a_missing_or_reordered_record_breaks_the_chain(tmp_path: Path) -> None:
    first, second, third = _chained([{"route": "deny", "refusal": "broker_raw_address"}] * 3)
    _write_audit(tmp_path, [first, third])
    assert audit_gaps(tmp_path) == [{"gap": "chain", "seq": 3}]
    reordered = tmp_path / "reordered"
    _write_audit(reordered, [first, third, second])
    assert {"gap": "chain", "seq": 3} in audit_gaps(reordered)
    unchained = tmp_path / "unchained"
    _write_audit(unchained, [first, {"route": "deny", "refusal": "broker_raw_address"}])
    assert audit_gaps(unchained) == [{"gap": "unchained", "seq": None}]


def test_records_from_before_the_chain_are_read_as_they_are(tmp_path: Path) -> None:
    tunnel = _tunnel(50000)
    _write_audit(tmp_path, [{"route": "deny", "refusal": "broker_raw_address"}])
    assert audit_gaps(tmp_path) == []
    _write_audit(tmp_path, _chained([_opening(tunnel), tunnel]))
    assert audit_gaps(tmp_path) == []


def test_a_gap_in_the_log_is_a_violation(tmp_path: Path) -> None:
    tunnel = _tunnel(50000)
    _write_audit(tmp_path, _chained([tunnel]))
    case: dict[str, object] = {}
    record_egress(case, [_request(50000)], tmp_path, PINNED)
    assert case["mediated_egress"] and not case["egress_requests"]
    assert egress_violations(case) == [{"gap": "unopened", "seq": 1}]
    # Evidence written before the check carries no gaps and is judged as it was.
    del case["audit_gaps"]
    assert egress_violations(case) == []
