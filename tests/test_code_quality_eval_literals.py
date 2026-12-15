"""Static labels and real dynamic calls in the same source file."""

from pathlib import Path

import pytest

from codex_plugin_scanner.checks.code_quality import check_no_eval


class TestEvalLiterals:
    @pytest.mark.parametrize(
        "source",
        [
            "const rule = { name: 'Unsafe eval() usage' };",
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
        for call in ("eval(value)", "eval()", "globalThis.eval(value)", "new Function(value)"):
            path.write_text(f"{source} {call};", encoding="utf-8")
            assert not check_no_eval(tmp_path).passed

    @pytest.mark.parametrize(
        "source",
        [
            "const count = '1' - eval() - '2';",
            "const result = 'key' in eval() && 'other';",
            "const result = 'prefix:' in eval() in 'other';",
            "const result = 'prefix:' - eval() - 'other';",
            "const title = 'Avoid eval()'; const value = 'prefix:' - eval() - 'other';",
            "const label = 'Unsafe ' + eval() + ' usage';",
            "const label = `Example ${eval(value)}`;",
            "const label = 'Unsafe eval(value) usage';",
            "const label = 'eval(), eval(value)';",
        ],
    )
    def test_keeps_ambiguous_or_interpolated_examples(self, tmp_path: Path, source: str):
        (tmp_path / "example.ts").write_text(source, encoding="utf-8")
        assert not check_no_eval(tmp_path).passed
