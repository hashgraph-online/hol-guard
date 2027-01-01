"""Synthetic ordered source observations and frozen code-quality oracle fixtures."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import PurePosixPath

from codex_plugin_scanner.checks import code_quality, code_quality_native
from codex_plugin_scanner.models import CheckResult


@dataclass(frozen=True)
class Source:
    path: str
    content: str | None

    @property
    def suffix(self) -> str:
        return PurePosixPath(self.path).suffix

    def relative_to(self, _root) -> PurePosixPath:
        return PurePosixPath(self.path)

    def read_text(self, *, encoding: str, errors: str) -> str:
        assert encoding == "utf-8" and errors == "ignore"
        if self.content is None:
            raise OSError("synthetic unreadable file")
        return self.content


# Rows are separate walks, so missing/changed content between passes is explicit.
_CASES = [
    ([], []),
    ([Source("PRIVATE_clean.py", "value = 1\n")], [Source("PRIVATE_clean.py", "value = 1\n")]),
    ([Source("PRIVATE_call.py", "eval(value)\n")], [Source("PRIVATE_call.py", "eval(value)\n")]),
    ([Source("PRIVATE_script.js", "new Function('return value')\n")], []),
    (
        [
            Source("PRIVATE_both.ts", "eval(value); new Function('return value');\n"),
            Source("PRIVATE_again.ts", "eval(value);\n"),
            Source("PRIVATE_last.ts", "eval(value);\n"),
        ],
        [
            Source("PRIVATE_last.ts", "exec(`command ${value}`);"),
            Source("PRIVATE_both.ts", "exec('command ' + value);"),
        ],
    ),
    (
        [
            Source("PRIVATE:colon.ts", "eval(value);"),
            Source(":PRIVATE-empty.ts", "new Function('return value');"),
            Source("PRIVATE__hol_scanner_slot_0__.ts", "eval(value);"),
        ],
        [Source("PRIVATE:colon.ts", "exec(`command ${value}`);")],
    ),
    (
        [
            Source("PRIVATE_unreadable.py", None),
            Source("PRIVATE_words.py", "# eval(value)\n'new Function()'\n"),
            Source("PRIVATE_unfinished.py", "eval(\n"),
            Source("PRIVATE_labels.ts", '"eval()",\n'),
            Source("PRIVATE_member.ts", "client /* synthetic */ . eval(value);\n"),
        ],
        [
            Source("PRIVATE_unreadable.py", None),
            Source("PRIVATE_comments.ts", "// exec(`command ${value}`);\n"),
            Source("PRIVATE_missing_end.ts", "exec(`command ${value}`); /*"),
        ],
    ),
    (
        [Source("PRIVATE_same.ts", "eval(value);"), Source("PRIVATE_same.ts", "new Function('x');")],
        [
            Source("PRIVATE_same.ts", "exec(`command ${value}`);"),
            Source("PRIVATE_same.ts", "exec(`command ${value}`);"),
        ],
    ),
    (
        [Source("PRIVATE_unicode-é.py", "eval(value)\n"), Source("PRIVATE_新.tsx", "eval(value);")],
        [Source("PRIVATE_新.tsx", "const c: string = `command ${value}`; cp.exec(c);")],
    ),
    # Preserve the landed JSX/TypeScript distinction and the long-member read.
    (
        [
            Source("PRIVATE_markup.ts", "const n = 'eval(x)'; const t = '</details>';\n"),
            Source("PRIVATE_markup.tsx", "const n = 'eval(x)'; const t = '</details>';\n"),
            Source("PRIVATE_literal.js", "const note = 'eval(x)'; const body = await (await fetch(url)).json();"),
        ],
        [
            Source("PRIVATE_shell-comment.ts", "// exec(`command ${value}`);\nrun();"),
            Source("PRIVATE_shell-real.ts", "exec(`command ${value}`); // done"),
        ],
    ),
    (
        [
            Source("PRIVATE_long.ts", "eval; labels['" + " " * 200_000 + "$'];\n"),
            Source("PRIVATE_repeated.py", "def build():\n    return map(eval, lines)\n"),
        ],
        [],
    ),
]


def cases():
    return [(list(dynamic), list(shell)) for dynamic, shell in _CASES]


def _token(index: int) -> str:
    return f"__hol_scanner_slot_{index}__"


def redacted_checks(
    checks: tuple[CheckResult, ...], slots: tuple[str, ...], dynamic: list[tuple[str, bool]], shell: list[str]
) -> list[dict[str, object]]:
    """Replace only known output locations, never arbitrary matching label substrings."""
    rows = [asdict(check) for check in checks]
    entries = [f"{path}: {'new Function()' if constructor else 'eval()'}" for path, constructor in dynamic]
    masked = [
        f"{_token(slots.index(path))}: {'new Function()' if constructor else 'eval()'}" for path, constructor in dynamic
    ]
    if entries:
        assert rows[0]["message"] == "Found: " + ", ".join(entries[:3])
        rows[0]["message"] = "Found: " + ", ".join(masked[:3])
    for finding, entry, marker, (path, _) in zip(rows[0]["findings"], entries, masked, dynamic, strict=True):
        assert finding["description"] == f"{entry} uses eval() or new Function()."
        finding["description"] = f"{marker} uses eval() or new Function()."
        assert finding["file_path"] == path.split(":", 1)[0]
        finding["file_path"] = _token(slots.index(finding["file_path"]))
        assert finding.pop("review_gap") is None
    if shell:
        assert rows[1]["message"] == "Shell injection patterns in: " + ", ".join(shell)
        rows[1]["message"] = "Shell injection patterns in: " + ", ".join(_token(slots.index(path)) for path in shell)
    for finding, path in zip(rows[1]["findings"], shell, strict=True):
        marker = _token(slots.index(path))
        assert finding["description"] == f"{path} interpolates untrusted values into a shell execution call."
        finding["description"] = f"{marker} interpolates untrusted values into a shell execution call."
        assert finding["file_path"] == path
        finding["file_path"] = marker
        assert finding.pop("review_gap") is None
    return rows


def capture(root, monkeypatch, fixture):
    walks = iter(fixture)
    with monkeypatch.context() as patch:
        patch.setattr(code_quality, "_find_code_files", lambda *_: next(walks))
        dynamic = code_quality._observe_eval(root)
        shell = code_quality._observe_shell(root)
    facts, slots = code_quality_native._facts(dynamic, shell)
    return facts, slots, dynamic, shell
