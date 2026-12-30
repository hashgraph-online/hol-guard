"""Complete public guidance selection preserves historical report text and unknown-ID privacy."""

import hashlib
import json

import pytest

from codex_plugin_scanner.rules import native_guidance
from codex_plugin_scanner.rules.guidance_table import guidance_table


@pytest.mark.parametrize(
    "mode", ["prior", "selected", "predispatch", "lost", "wrong_digest", "wrong_text", "wrong_order", "wrong_type"]
)
def test_public_guidance_projection(monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    table = guidance_table()
    known = sorted(set(table["package"]) | set(table["analyzer"]) | set(table["specs"]))
    expected = {rule: native_guidance._known(rule) for rule in known}
    calls = []

    def transport(feature, command, prepare, **options):
        assert feature == "native-scanner-rule-guidance-v1"
        assert command == "scanner-rule-guidance"
        calls.append(feature)
        if mode == "prior":
            return None
        request = prepare()
        assert "private-unknown" not in request
        assert json.loads(request)["rules"] == known
        if mode == "predispatch":
            return None
        options["on_dispatch"]()
        if mode == "lost":
            return None
        rows = [[rule, *expected[rule]] for rule in known]
        digest = hashlib.sha256(request.encode("ascii")).hexdigest()
        if mode == "wrong_digest":
            digest = "0" * 64
        elif mode == "wrong_text":
            rows[0][1] = "false safe example"
        elif mode == "wrong_order":
            rows.reverse()
        elif mode == "wrong_type":
            rows[0][4] = 0
        return {"schema": "guard.scanner-guidance-result.v1", "request_sha256": digest, "rows": rows}

    monkeypatch.setattr(native_guidance, "runtime_answer", transport)
    if mode != "prior":

        def forbidden(*args, **kwargs):
            pytest.fail("Selected native guidance used the Python selector")

        monkeypatch.setattr(native_guidance, "_known", forbidden)
    if mode in ("prior", "selected"):
        assert native_guidance.project_guidance([*known, "private-unknown", known[0]]) == expected
    else:
        with pytest.raises(ValueError):
            native_guidance.project_guidance([*known, "private-unknown", known[0]])
    assert len(calls) == 1


def test_public_rule_guidance_manifest_matches_live_registry() -> None:
    from codex_plugin_scanner.rules import registry

    table = guidance_table()
    assert table["docs_root"] == registry._DOC_ROOT
    assert table["published"] == registry._PUBLISHED_RULE_LINKS_BY_ID
    assert table["specs"] == {
        rule.rule_id: [rule.safe_example, rule.dangerous_example, rule.docs_url, rule.fixable]
        for rule in registry.RULE_SPECS
    }


@pytest.mark.parametrize("mode", ["valid", "duplicate", "deep"])
def test_ambiguous_report_guidance_native_json_refuses(monkeypatch: pytest.MonkeyPatch, tmp_path, mode: str) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner.guard import native_runtime

    expected = native_guidance._known("README_MISSING")
    binary = tmp_path / "synthetic-runtime"
    calls = []
    monkeypatch.setattr(
        native_runtime,
        "native_runtime_status",
        lambda **kwargs: SimpleNamespace(
            available=True,
            compatible=True,
            identity=SimpleNamespace(path=binary),
            capabilities=SimpleNamespace(features=("native-scanner-rule-guidance-v1",)),
        ),
    )

    def process(path, args, **kwargs):
        assert path == binary and args == ("scanner-rule-guidance", "--stdin")
        calls.append(args)
        reply = json.dumps(
            {
                "schema": "guard.scanner-guidance-result.v1",
                "request_sha256": hashlib.sha256(kwargs["input_text"].encode("ascii")).hexdigest(),
                "rows": [["README_MISSING", *expected]],
            },
            separators=(",", ":"),
        )
        if mode == "duplicate":
            return reply.replace('"rows":', '"rows":[],"rows":', 1)
        if mode == "deep":
            return '{"rows":' + "[" * 1800 + "null" + "]" * 1800 + "}"
        return reply

    def forbidden(*args, **kwargs):
        pytest.fail("Selected guidance attempted the compatibility path")

    monkeypatch.setattr(native_runtime, "_run_native_process", process)
    monkeypatch.setattr(native_guidance, "_known", forbidden)
    if mode == "valid":
        assert native_guidance.project_guidance(["README_MISSING"]) == {"README_MISSING": expected}
    else:
        with pytest.raises(ValueError):
            native_guidance.project_guidance(["README_MISSING"])
    assert calls == [("scanner-rule-guidance", "--stdin")]
