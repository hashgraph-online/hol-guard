"""Static labels and real dynamic calls in the same source file."""

from pathlib import Path

import pytest

from codex_plugin_scanner.checks.code_quality import check_no_eval


class TestEvalLiterals:
    @pytest.mark.parametrize(
        "source",
        [
            "const rule = { name: 'Unsafe eval() usage' };",
            "const rule = { name: 'Unsafe new Function() usage' };",
            "const advice = 'Avoid eval(). Use JSON.parse() instead.';",
            "const advice = 'Check timer/interval usage similar to eval()';",
            "const advice = 'Avoid new Function(). Use a parser.';",
            "const items = ['Avoid eval().', 'Avoid new Function().'];",
            'const title = "Avoid eval()";',
            "const advice = [\n  'Check for eval(), exec(), or other user-controlled code',\n];",
            "const labels = ['Avoid eval()', 'Avoid exec()'];",
            "const a = 'Avoid eval()'; const b = 'Unsafe eval() usage';",
            "const a = 'heading'; const b = 'Avoid eval()';",
            "const choices = ['header', 'Avoid eval()', 'No eval()'];",
            "const rule = { name: 'Avoid eval()' }; const title = 'No eval()';",
            "const items = ['Avoid eval()']; const other = ['No eval()'];",
            r"""const matches = (text: string) => /^eval(?:\s+--)?\s+["']?/.test(text);""",
        ],
    )
    def test_distinguishes_static_examples_from_calls(self, tmp_path: Path, source: str):
        path = tmp_path / "example.ts"
        path.write_text(source, encoding="utf-8")
        assert check_no_eval(tmp_path).passed
        for call in ("eval(value)", "eval()", "globalThis.eval(value)", "new Function(value)", "new Function()"):
            for separator in (" ", "\n"):
                path.write_text(f"{source}{separator}{call};", encoding="utf-8")
                result = check_no_eval(tmp_path)
                assert not result.passed
                expected = "new Function()" if call.startswith("new ") else "eval()"
                assert result.message == f"Found: example.ts: {expected}"

    @pytest.mark.parametrize(
        "source",
        [
            "const count = '1' - eval() - '2';",
            "const next = 'prefix:' in new Function() in 'other';",
            "const label = `Example ${new Function()}`;",
            "const result = 'key' in eval() && 'other';",
            "const result = 'prefix:' in eval() in 'other';",
            "const result = 'prefix:' - eval() - 'other';",
            "const title = 'Avoid eval()'; const value = 'prefix:' - eval() - 'other';",
            "const label = 'Unsafe ' + eval() + ' usage';",
            "const label = `Example ${eval(value)}`;",
        ],
    )
    def test_keeps_ambiguous_or_interpolated_examples(self, tmp_path: Path, source: str):
        (tmp_path / "example.ts").write_text(source, encoding="utf-8")
        assert not check_no_eval(tmp_path).passed

    @pytest.mark.parametrize(
        "source",
        [
            "const label = 'new Function(value)';",
            "const label = 'Unsafe eval(value) usage';",
            "const label = 'eval(), eval(value)';",
        ],
    )
    def test_label_with_a_full_call_counts_only_where_text_can_run(self, tmp_path: Path, source: str):
        path = tmp_path / "example.ts"
        path.write_text(source, encoding="utf-8")
        assert check_no_eval(tmp_path).passed
        for sink in ("setTimeout(label);", "window[name](label);", "fs.writeFileSync(path, label);"):
            path.write_text(f"{source}\n{sink}", encoding="utf-8")
            assert not check_no_eval(tmp_path).passed

    @pytest.mark.parametrize(
        "note",
        [
            "    // A previous eval (unresolved marker",
            "// Don't use eval(value) or new Function()!",
            "/** Never use new Function(input). */",
            "// Avoid eval().\u2028// Avoid new Function().",
        ],
    )
    def test_standalone_script_comments(self, tmp_path: Path, note: str):
        (tmp_path / "example.ts").write_text(note, encoding="utf-8")
        assert check_no_eval(tmp_path).passed

    def test_comment_prose_does_not_hide_executable_code(self, tmp_path: Path):
        path = tmp_path / "example.ts"
        note = "    // A previous eval (unresolved marker"
        path.write_text(note + "\nconst result = 1;", encoding="utf-8")
        assert check_no_eval(tmp_path).passed
        for source in (
            note + "\neval(value);",
            note + "\u2028eval(value);",
            note + "\u2029new Function(value);",
            "/** example */ new Function(input); /* end */",
            "/* note\n// */ eval(value);",
            "const text = `\n// ${eval(value)}`;",
            "const count = 1; // note\nnew Function(value);",
        ):
            path.write_text(source, encoding="utf-8")
            assert not check_no_eval(tmp_path).passed

    @pytest.mark.parametrize("separator", ["\u2028", "\u2029"])
    @pytest.mark.parametrize("call", ["eval(value)", "new Function(value)"])
    def test_separator_inside_string_keeps_call(self, tmp_path: Path, separator: str, call: str):
        source = f'const label = "heading{separator}//"; {call};'
        (tmp_path / "example.ts").write_text(source, encoding="utf-8")
        assert not check_no_eval(tmp_path).passed

    def test_python_floor_division_keeps_call(self, tmp_path: Path):
        (tmp_path / "example.py").write_text("count = (total\n  // eval(value))", encoding="utf-8")
        assert not check_no_eval(tmp_path).passed
