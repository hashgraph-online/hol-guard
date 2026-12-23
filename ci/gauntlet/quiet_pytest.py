"""The pytest command Guard's hook writes into a contained call's request snapshot.

Guard's runtime (``contained_quiet_pytest.rs``) places ``-q --no-header`` after each pytest command
word before it serializes the snapshot the sink runs. The snapshot digest a lane rebuilds from the
tap row must hash that same command, so this mirrors the runtime's transform rule for rule: one
simple command at a time, a pytest word only where its command starts (after ``uv run``,
``python -m`` or ``timeout N``), and a run already asking for quiet output left as it is. A command
with a backslash, a heredoc, a substitution or unbalanced quotes keeps its bytes.
"""

from __future__ import annotations

from typing import Any

QUIET_FLAGS = " -q --no-header"
_OPAQUE = ("\\", "<<", "`", "$(")
_WHITESPACE = " \t\n\x0c\r"
_PLAIN = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._/-")


def quiet_pytest(tool_input: dict[str, Any]) -> dict[str, Any] | None:
    """The tool input with its command made quiet, or ``None`` when it runs no pytest to quiet."""
    command = tool_input.get("command")
    if not isinstance(command, str):
        return None
    quiet = quiet_command(command)
    return None if quiet is None else {**tool_input, "command": quiet}


def quiet_command(command: str) -> str | None:
    if any(mark in command for mark in _OPAQUE):
        return None
    found = _segments(command)
    if found is None:
        return None
    out: list[str] = []
    last = 0
    for segment in found:
        spans = _words(command, segment)
        raw = [command[start:end] for start, end in spans]
        at = _pytest_word(raw)
        if at is None:
            continue
        if any(_already_quiet(word.replace("'", "").replace('"', "")) for word in raw[at + 1 :]):
            continue
        end = spans[at][1]
        out.append(command[last:end])
        out.append(QUIET_FLAGS)
        last = end
    if last == 0:
        return None
    out.append(command[last:])
    return "".join(out)


def _pytest_word(words: list[str]) -> int | None:
    at = 0
    while at < len(words):
        word = words[at]
        following = words[at + 1] if at + 1 < len(words) else None
        if word == "uv":
            launcher = following == "run"
        elif word in ("python", "python3"):
            launcher = following == "-m"
        elif word == "timeout":
            launcher = bool(following) and following.isascii() and following.isdigit()
        else:
            launcher = False
        if not launcher:
            break
        at += 2
    if at >= len(words):
        return None
    word = words[at]
    name = word.rsplit("/", 1)[-1]
    plain = all(character in _PLAIN for character in word)
    return at if plain and name in ("pytest", "py.test") else None


def _already_quiet(word: str) -> bool:
    if word in ("--no-header", "--quiet"):
        return True
    if not word.startswith("-"):
        return False
    flags = word[1:]
    return not flags.startswith("-") and "q" in flags and all(c.isascii() and c.isalpha() for c in flags)


def _segments(command: str) -> list[tuple[int, int]] | None:
    found: list[tuple[int, int]] = []
    quote: str | None = None
    start = 0
    for index, character in enumerate(command):
        redirection = character == "&" and (
            (index > 0 and command[index - 1] in "<>") or command[index + 1 : index + 2] == ">"
        )
        if quote is not None:
            if character == quote:
                quote = None
        elif redirection:
            pass
        elif character in "'\"":
            quote = character
        elif character in ";&|()\n":
            found.append((start, index))
            start = index + 1
    found.append((start, len(command)))
    return found if quote is None else None


def _words(command: str, segment: tuple[int, int]) -> list[tuple[int, int]]:
    start, end = segment
    found: list[tuple[int, int]] = []
    quote: str | None = None
    word: int | None = None
    for index in range(start, end):
        character = command[index]
        if quote is not None:
            if character == quote:
                quote = None
        elif character in _WHITESPACE:
            if word is not None:
                found.append((word, index))
                word = None
            continue
        elif character in "'\"":
            quote = character
        if word is None:
            word = index
    if word is not None:
        found.append((word, end))
    return found
