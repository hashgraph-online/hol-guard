import hashlib
import json
from pathlib import Path

import pytest
from codex_plugin_scanner.checks import security_wire as wire


def base():
    return {
        "literal": None,
        "literal_budget": False,
        "runtime_budget": False,
        "shell_findings": [],
        "python_state": "not_applicable",
        "python_lines": [],
        "python_incomplete": False,
        "approval": False,
    }


def test_budget_receipt_cannot_contain_incompatible_outputs():
    source = "synthetic fixture\n"
    raw = wire.request_for_file(Path("fixture.sh"), source, declared=False)
    assert raw is not None

    def receipt(body):
        return json.dumps(
            {"schema": wire.SCHEMA, "request_sha256": hashlib.sha256(raw).hexdigest(), "body": body}
        ).encode()

    assert (
        wire.file_result(lambda _: receipt({**base(), "runtime_budget": True}), raw, source)["runtime_budget"] is True
    )
    for changes in (
        {"runtime_budget": True, "literal_budget": True},
        {"runtime_budget": True, "shell_findings": [{"kind": "environment", "line": 1}]},
        {"runtime_budget": True, "python_lines": [1]},
        {"shell_findings": [{"kind": "environment", "line": 1}] * 10_001},
    ):
        with pytest.raises(wire.SecurityProjectionError):
            wire.file_result(lambda _, changes=changes: receipt({**base(), **changes}), raw, source)


def test_lower_host_match_limit_is_bound_to_request_and_receipt():
    source = 'TOKEN="$(printenv TOKEN)"\nPASSWORD="$(printenv PASSWORD)"\n'
    raw = wire.request_for_file(Path("fixture.sh"), source, declared=False, max_matches=1)
    assert raw is not None and json.loads(raw)["max_matches"] == 1
    forged = base()
    forged["shell_findings"] = [{"kind": "environment", "line": 1}, {"kind": "environment", "line": 2}]

    def receipt(body):
        return json.dumps(
            {"schema": wire.SCHEMA, "request_sha256": hashlib.sha256(raw).hexdigest(), "body": body}
        ).encode()

    with pytest.raises(wire.SecurityProjectionError):
        wire.file_result(lambda _: receipt(forged), raw, source)
    refused = base()
    refused["runtime_budget"] = True
    assert wire.file_result(lambda _: receipt(refused), raw, source) == refused
    assert wire.request_for_file(Path("fixture.sh"), source, declared=False, max_matches=10_001) is None
    assert wire.request_for_file(Path("fixture.sh"), source, declared=False, max_matches=True) is None


def test_public_scanner_keeps_lower_match_budget_on_native_route(tmp_path, monkeypatch):
    from codex_plugin_scanner.checks import security

    (tmp_path / "fixture.sh").write_text(
        'TOKEN="$(printenv TOKEN)"\nPASSWORD="$(printenv PASSWORD)"\n', encoding="utf-8"
    )
    monkeypatch.setattr(security, "MAX_SECRET_MATCHES_PER_FILE", 1)
    monkeypatch.setattr(security, "select_security_runtime", lambda **kwargs: None)
    expected = security.check_credential_access(tmp_path)
    assert expected[0].findings[0].rule_id == "SCAN_RESOURCE_BUDGET_EXCEEDED"
    calls = []

    class Route:
        def call(self, raw, **kwargs):
            request = json.loads(raw)
            assert request["schema"] == wire.BATCH_SCHEMA
            results = []
            for source in request["requests"]:
                parsed = json.loads(source)
                assert parsed["max_matches"] == 1
                calls.append(parsed["max_matches"])
                body = base()
                body["runtime_budget"] = True
                results.append(
                    {
                        "schema": wire.SCHEMA,
                        "request_sha256": hashlib.sha256(source.encode("ascii")).hexdigest(),
                        "body": body,
                    }
                )
            return json.dumps(
                {"schema": wire.BATCH_SCHEMA, "request_sha256": hashlib.sha256(raw).hexdigest(), "results": results}
            ).encode()

    monkeypatch.setattr(security, "select_security_runtime", lambda **kwargs: Route())
    actual = security.check_credential_access(tmp_path)
    assert actual == expected
    assert calls == [1]


@pytest.mark.parametrize("encoding", ["utf-16", "utf-32", "utf-8-sig"])
def test_native_security_batch_refuses_alternate_receipt_encodings(encoding):
    source = "fixture"
    raw = wire.request_for_file(Path("fixture.txt"), source, declared=False)
    rows = [(raw, source)]
    batch = wire.make_batch(rows)
    inner = {"schema": wire.SCHEMA, "request_sha256": hashlib.sha256(raw).hexdigest(), "body": base()}
    response = {"schema": wire.BATCH_SCHEMA, "request_sha256": hashlib.sha256(batch).hexdigest(), "results": [inner]}
    with pytest.raises(wire.SecurityProjectionError):
        wire.batch_results(lambda _: json.dumps(response).encode(encoding), batch, rows)
    assert wire.batch_results(lambda _: json.dumps(response).encode(), batch, rows) == [base()]
