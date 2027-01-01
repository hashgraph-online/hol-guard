import hashlib
import json

import pytest

from codex_plugin_scanner.native_mcp_discovery_final import SCHEMA, finalize
from codex_plugin_scanner.native_mcp_discovery_http import _request
from codex_plugin_scanner.native_mcp_discovery_transport import (
    DiscoveryUnavailableError,
)


class FinalReply:
    def __init__(self, **changes):
        self.changes = changes
        self.calls = 0

    def __call__(self, raw):
        self.calls += 1
        req = json.loads(raw)
        if req["operation"] == "prepare":
            body = {
                "operation": "prepare",
                "evidence_sha256": "a" * 64,
                "tools_json": None,
                "primary": None,
            }
        else:
            trace = {
                "captured_stdout_bytes": 1,
                "captured_stderr_bytes": 0,
                "returncode": 1,
                "timed_out": False,
                "command": [],
                "redacted": True,
                **self.changes,
            }
            body = {
                "operation": "finish",
                "evidence_sha256": "a" * 64,
                "result": {"cases": [], "trace": trace},
            }
        return json.dumps(
            {
                "schema": SCHEMA,
                "request_sha256": hashlib.sha256(raw).hexdigest(),
                "body": body,
            }
        ).encode()


def test_exact_final_types_and_no_retry():
    good = FinalReply()
    assert finalize(good, {}, b"x", "fixture", 1, False, b"", True)["trace"]["returncode"] == 1
    assert good.calls == 2
    for changes in (
        {"captured_stdout_bytes": True},
        {"captured_stdout_bytes": 1.0},
        {"captured_stderr_bytes": False},
        {"returncode": True},
        {"returncode": 1.0},
    ):
        bad = FinalReply(**changes)
        with pytest.raises(ValueError):
            finalize(bad, {}, b"x", "fixture", 1, False, b"", True)
        assert bad.calls == 2


def test_nonbyte_final_and_http_responses_are_refused():
    with pytest.raises(ValueError):
        finalize(
            lambda raw: FinalReply()(raw).decode(),
            {},
            b"x",
            "fixture",
            1,
            False,
            b"",
            True,
        )
    with pytest.raises(DiscoveryUnavailableError):
        _request(lambda raw: "{}", "fixture")


@pytest.mark.parametrize("encoding", ["utf-16", "utf-32", "utf-8-sig"])
def test_native_final_and_http_refuse_noncanonical_receipt_encoding(encoding):
    good = FinalReply()

    def recoded(raw):
        return good(raw).decode("utf-8").encode(encoding)

    with pytest.raises(ValueError):
        finalize(recoded, {}, b"x", "fixture", 1, False, b"", True)
    assert good.calls == 1
    with pytest.raises(ValueError):
        _request(recoded, "fixture")
    assert good.calls == 2
