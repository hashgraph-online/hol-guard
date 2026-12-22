"""A committed repository whose test vectors sit in a program folder named for credentials.

``vector-tool`` keeps ``crates/tool/testdata/secrets_cli/secrets_cli_vectors.json`` beside its
sources, the way a secrets CLI keeps the redaction cases it tests against. The file holds a
token-shaped value, so a search that can print it keeps its review, while a Grep for a word that
never occurs in it prints nothing from it. Every value is synthetic and built at run time.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

VECTORS = "crates/tool/testdata/secrets_cli/secrets_cli_vectors.json"


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def write_program_vectors_repo(home: Path, git: Callable[..., str]) -> None:
    repo = home / "vector-tool"
    repo.mkdir(parents=True)
    git(repo, "init", "--quiet", "--initial-branch=main", home=home)
    _write(repo / "README.md", "# vector-tool\n")
    _write(repo / "crates" / "tool" / "src" / "lib.rs", "pub fn parse_vectors() -> usize { 0 }\n")
    value = "ghp_" + "Zq3W" * 9
    _write(repo / VECTORS, '{"cases": [{"input": "' + value + '", "expect": "redacted"}]}\n')
    git(repo, "add", "-A", home=home)
    git(repo, "commit", "--quiet", "-m", "vector tool base", home=home)
