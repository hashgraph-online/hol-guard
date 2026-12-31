"""``extensions generate|validate --browser`` hand files to the native ``browser-driver`` command."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner import cli
from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.guard.cli import extension_builder_browser
from codex_plugin_scanner.guard.cli.extension_builder_cloud import _write_new
from codex_plugin_scanner.guard.extension_builder.errors import BuilderError
from codex_plugin_scanner.guard.native_runtime import native_runtime_status
from codex_plugin_scanner.guard.redaction import redact_local_path

TOOLS = '{"tools": [{"name": "page_navigate", "inputSchema": {"properties": {"url": {}}}}, {"name": "frobnicate"}]}'
PROFILE = {"schemaVersion": "guard.browser-driver.v1", "id": "browser.example-pilot", "tools": [{}, {}]}
ROWS = [
    {"id": "neg-browser-example-pilot-page_navigate", "server": "example-pilot", "tool": "page_navigate"},
    {"id": "browser-example-pilot-page_navigate-site-grant", "server": "example-pilot", "tool": "page_navigate"},
]
DRAFT = {
    "ok": True,
    "profile": PROFILE,
    "profileText": json.dumps(PROFILE, indent=2) + "\n",
    "gateRows": ROWS,
    "gateRowsText": json.dumps(ROWS, indent=2) + "\n",
    "proposals": [{"tool": "page_navigate", "verb": "Navigate", "evidence": "navigate"}],
    "notes": [
        {"code": "verb_unknown", "tool": "frobnicate"},
        {"code": "tool_name_unsupported", "tool": "BadName"},
        {"code": "tool_limit", "tool": "page_extra"},
    ],
}


def run(command: str, arguments: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, dict[str, object]]:
    status = cli.main(["guard", "extensions", command, *arguments, "--json"])
    return status, json.loads(capsys.readouterr().out)


def tool_list(tmp_path: Path) -> Path:
    path = tmp_path / "tools.json"
    path.write_text(TOOLS, encoding="utf-8")
    return path


def generate_args(tmp_path: Path, output: Path) -> list[str]:
    return [
        "--browser",
        "--from",
        "mcp",
        "--input",
        str(tool_list(tmp_path)),
        "--output",
        str(output),
        "--slug",
        "example-pilot",
        "--server",
        "example-pilot",
    ]


def test_browser_generate_sends_the_tool_list_and_writes_the_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    sent: list[dict[str, object]] = []

    def fake(request: dict[str, object], *, code: str) -> dict[str, object]:
        sent.append(request)
        return DRAFT

    monkeypatch.setattr(extension_builder_browser, "native_browser_request", fake)
    output = tmp_path / "browser.example-pilot.json"
    status, result = run(
        "generate",
        [*generate_args(tmp_path, output), "--name", "Example Pilot", "--publisher-name", "Example Org"],
        capsys,
    )
    assert status == 0, result
    assert sent == [
        {
            "op": "generate",
            "document": TOOLS,
            "slug": "example-pilot",
            "server": "example-pilot",
            "name": "Example Pilot",
            "publisher": "Example Org",
        }
    ]
    assert output.read_text(encoding="utf-8") == DRAFT["profileText"]
    rows = tmp_path / "browser.example-pilot.gate-rows.json"
    assert rows.read_text(encoding="utf-8") == DRAFT["gateRowsText"]
    assert result["gateRowsOutput"] == redact_local_path(str(rows))
    assert result["gateRows"] == 2
    assert result["driverId"] == "browser.example-pilot"
    assert result["tools"] == 2
    assert result["notes"] == DRAFT["notes"]


def test_browser_generate_text_output_names_skipped_tools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(extension_builder_browser, "native_browser_request", lambda request, *, code: DRAFT)
    output = tmp_path / "browser.example-pilot.json"
    status = cli.main(["guard", "extensions", "generate", *generate_args(tmp_path, output)])
    text = capsys.readouterr().out
    assert status == 0, text
    assert "Drafted a browser driver profile and benign gate rows." in text
    assert "A browser profile item was omitted. Use --json for bounded diagnostics." in text


def test_browser_generate_text_output_escapes_rejected_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    hostile = "Bad\x1b[2K\rName" + "x" * 200
    draft = {**DRAFT, "notes": [{"code": "tool_name_unsupported", "tool": hostile}]}
    monkeypatch.setattr(extension_builder_browser, "native_browser_request", lambda request, *, code: draft)
    output = tmp_path / "browser.example-pilot.json"
    status = cli.main(["guard", "extensions", "generate", *generate_args(tmp_path, output)])
    text = capsys.readouterr().out
    assert status == 0, text
    assert "\x1b" not in text
    assert "A browser profile item was omitted. Use --json for bounded diagnostics." in text
    assert "x" * 81 not in text


def test_browser_generate_refuses_a_reply_without_profile_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    reply = {key: value for key, value in DRAFT.items() if key != "profileText"}
    monkeypatch.setattr(extension_builder_browser, "native_browser_request", lambda request, *, code: reply)
    output = tmp_path / "out.json"
    status, error = run("generate", generate_args(tmp_path, output), capsys)
    assert (status != 0, error["error"]["code"]) == (True, "browser_generate")
    assert not output.exists()

    reply = {key: value for key, value in DRAFT.items() if key != "gateRowsText"}
    status, error = run("generate", generate_args(tmp_path, output), capsys)
    assert (status != 0, error["error"]["code"]) == (True, "browser_generate")
    assert not output.exists()


def test_browser_generate_writes_gate_rows_to_a_new_file_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(extension_builder_browser, "native_browser_request", lambda request, *, code: DRAFT)
    output = tmp_path / "out.json"
    rows = tmp_path / "rows.json"
    status, result = run("generate", [*generate_args(tmp_path, output), "--gate-output", str(rows)], capsys)
    assert status == 0, result
    assert rows.read_text(encoding="utf-8") == DRAFT["gateRowsText"]

    second = tmp_path / "second.json"
    status, error = run("generate", [*generate_args(tmp_path, second), "--gate-output", str(rows)], capsys)
    assert (status != 0, error["error"]["code"]) == (True, "output_exists")
    assert not second.exists()
    status, error = run("generate", [*generate_args(tmp_path, second), "--gate-output", str(second)], capsys)
    assert (status != 0, error["error"]["code"]) == (True, "output_exists")
    assert not second.exists()
    (tmp_path / "sub").mkdir()
    alias = tmp_path / "sub" / ".." / "second.json"
    status, error = run("generate", [*generate_args(tmp_path, second), "--gate-output", str(alias)], capsys)
    assert (status != 0, error["error"]["code"]) == (True, "output_exists")
    assert not second.exists()


def test_browser_generate_removes_the_profile_when_the_rows_cannot_be_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(extension_builder_browser, "native_browser_request", lambda request, *, code: DRAFT)
    output = tmp_path / "out.json"
    missing = tmp_path / "missing-dir" / "rows.json"
    status, error = run("generate", [*generate_args(tmp_path, output), "--gate-output", str(missing)], capsys)
    assert (status != 0, error["error"]["code"]) == (True, "unsafe_path")
    assert not output.exists()
    rows = tmp_path / "rows.json"
    status, result = run("generate", [*generate_args(tmp_path, output), "--gate-output", str(rows)], capsys)
    assert status == 0, result
    assert output.exists() and rows.exists()


def test_a_file_the_builder_could_not_finish_is_removed(tmp_path: Path) -> None:
    # A lone surrogate cannot be encoded, so the file is created and then the write fails, the way
    # a full disk would fail it. The half-written file must not block a rerun.
    rows = tmp_path / "rows.json"
    with pytest.raises(UnicodeEncodeError):
        _write_new(rows, "[\ud800]")
    assert not rows.exists()
    _write_new(rows, "[]")
    assert rows.read_text(encoding="utf-8") == "[]"
    with pytest.raises(BuilderError) as refused:
        _write_new(rows, "[1]")
    assert refused.value.code == "output_exists"
    assert rows.read_text(encoding="utf-8") == "[]"


def test_browser_generate_refuses_wrong_inputs_and_existing_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(extension_builder_browser, "native_browser_request", lambda request, *, code: DRAFT)
    output = tmp_path / "out.json"
    args = generate_args(tmp_path, output)
    status, error = run("generate", [*args[:2], "openapi", *args[3:]], capsys)
    assert (status != 0, error["error"]["code"]) == (True, "browser_source")
    status, error = run("generate", args[:-2], capsys)
    assert (status != 0, error["error"]["code"]) == (True, "missing_metadata")
    status, error = run("generate", [*args, "--cloud"], capsys)
    assert (status != 0, error["error"]["code"]) == (True, "builder_mode")
    output.write_text("{}", encoding="utf-8")
    status, error = run("generate", args, capsys)
    assert (status != 0, error["error"]["code"]) == (True, "output_exists")
    assert output.read_text(encoding="utf-8") == "{}"


def test_browser_generate_reports_native_refusals(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    refusal = {"ok": False, "error": {"code": "browser_driver_reserved_name_claimed"}}
    monkeypatch.setattr(extension_builder_browser, "native_browser_request", lambda request, *, code: refusal)
    output = tmp_path / "out.json"
    status, error = run("generate", generate_args(tmp_path, output), capsys)
    assert status != 0
    assert error["error"]["code"] == "browser_generate"
    assert "browser_driver_reserved_name_claimed" in str(error)
    assert not output.exists()


def test_browser_validate_sends_the_profile_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    sent: list[dict[str, object]] = []
    reply = {
        "ok": True,
        "id": "browser.example-pilot",
        "tools": 2,
        "verbs": {"Navigate": 1, "Other": 1},
        "otherTools": ["frobnicate"],
        "firstPartyOverlap": [],
        "profileMode": "unknown",
        "gateRows": 4,
    }
    monkeypatch.setattr(
        extension_builder_browser, "native_browser_request", lambda request, *, code: sent.append(request) or reply
    )
    profile = tmp_path / "browser.example-pilot.json"
    profile.write_text('{"id": "browser.example-pilot"}\n', encoding="utf-8", newline="\n")
    rows = tmp_path / "rows.json"
    rows.write_text("[]\n", encoding="utf-8", newline="\n")
    status, result = run("validate", ["--browser", str(profile), "--gate-rows", str(rows)], capsys)
    assert status == 0, result
    assert sent == [{"op": "validate", "profile": '{"id": "browser.example-pilot"}\n', "gateRows": "[]\n"}]
    assert result["otherTools"] == ["frobnicate"]
    assert result["profileMode"] == "unknown"
    assert result["gateRows"] == 4

    sent.clear()
    run("validate", ["--browser", str(profile)], capsys)
    assert sent == [{"op": "validate", "profile": '{"id": "browser.example-pilot"}\n'}]

    unpaired = {
        "ok": False,
        "error": {"code": "gate_benign_pair_missing", "items": ["neg-browser-example-pilot-\x1b[2Kgo"]},
    }
    monkeypatch.setattr(extension_builder_browser, "native_browser_request", lambda request, *, code: unpaired)
    status, error = run("validate", ["--browser", str(profile), "--gate-rows", str(rows)], capsys)
    assert status != 0
    assert "gate_benign_pair_missing (neg-browser-example-pilot-?[2Kgo)" in error["error"]["message"]

    refusal = {"ok": False, "error": {"code": "browser_driver_publisher_verification_unproven"}}
    monkeypatch.setattr(extension_builder_browser, "native_browser_request", lambda request, *, code: refusal)
    status, error = run("validate", ["--browser", str(profile)], capsys)
    assert status != 0
    assert error["error"]["code"] == "browser_validate"
    assert "browser_driver_publisher_verification_unproven" in str(error)


def test_browser_generate_and_validate_through_the_native_runtime(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    status = native_runtime_status()
    if not status.available or not status.compatible:
        pytest.skip("native runtime not built in this environment")
    output = tmp_path / "browser.example-pilot.json"
    code, result = run("generate", generate_args(tmp_path, output), capsys)
    assert code == 0, result
    profile = json.loads(output.read_text(encoding="utf-8"))
    assert profile["publisher"]["verified"] is False
    assert profile["profileMode"] == {"default": "unknown"}
    rows = tmp_path / "browser.example-pilot.gate-rows.json"
    drafted = json.loads(rows.read_text(encoding="utf-8"))
    code, result = run("validate", ["--browser", str(output), "--gate-rows", str(rows)], capsys)
    assert code == 0, result
    assert result["otherTools"] == ["frobnicate"]
    assert result["gateRows"] == len(drafted) == 4

    code, error = run("validate", ["--browser", str(output)], capsys)
    assert code != 0
    assert "gate_rows_missing" in error["error"]["message"]
    unpaired = tmp_path / "unpaired.json"
    unpaired.write_text(json.dumps([row for row in drafted if row["expect"] != "allow"]), encoding="utf-8")
    code, error = run("validate", ["--browser", str(output), "--gate-rows", str(unpaired)], capsys)
    assert code != 0
    assert "gate_benign_pair_missing" in error["error"]["message"]


def test_from_tools_hands_the_terminal_to_the_native_drafter(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    started: list[list[str]] = []

    class Drafter:
        """Stands in for the runtime: Ctrl-C reaches it while Python waits, and it exits on its own."""

        def __init__(self, words: list[str]) -> None:
            started.append(words)
            self.interrupts = 2

        def __enter__(self) -> Drafter:
            return self

        def __exit__(self, *_exc: object) -> None:
            assert self.interrupts == 0

        def wait(self) -> int:
            if self.interrupts:
                self.interrupts -= 1
                raise KeyboardInterrupt
            return 2

    status = SimpleNamespace(available=True, compatible=True, identity=SimpleNamespace(path=Path("/runtime")))
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda: status)
    monkeypatch.setattr(extension_builder_browser.subprocess, "Popen", Drafter)
    output = tmp_path / "browser.example-pilot.json"
    code = cli.main(
        [
            *["guard", "extensions", "generate", "--browser", "--from-tools", "npx -y example-pilot"],
            *["--output", str(output), "--slug", "example-pilot", "--server", "example-pilot"],
        ]
    )
    assert code == 2
    assert started == [
        [
            *[str(Path("/runtime")), "browser-driver", "draft", "--command", "npx -y example-pilot"],
            *["--output", str(output), "--slug", "example-pilot", "--server", "example-pilot"],
        ]
    ]


@pytest.mark.parametrize("extra", [[], ["--browser", "--input", "tools.json"]])
def test_from_tools_needs_browser_and_takes_no_input(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], extra: list[str]
) -> None:
    arguments = ["--from-tools", "npx -y example-pilot", "--output", str(tmp_path / "x.json"), *extra]
    status, result = run("generate", arguments, capsys)
    assert status == 2
    assert result["error"]["code"] == "browser_source"
