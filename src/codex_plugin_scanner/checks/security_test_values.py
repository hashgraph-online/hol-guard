"""Recognize readable made-up credential values in test code."""

from __future__ import annotations

import re
from pathlib import Path

TEST_FILE_RE = re.compile(r"(?:^test_|\.test\.[^.]+$|\.spec\.[^.]+$|_test\.[^.]+$)", re.I)
_TEST_PATH_PARTS = frozenset({"tests", "test", "__tests__", "fixtures", "fixture"})
_STAND_IN_WORDS = frozenset(
    {"test", "tests", "testing", "fake", "dummy", "mock", "stub", "fixture", "sample", "example", "placeholder"}
    | {"invalid", "bogus", "synthetic", "sentinel"}
)
# Words that only name what a value is for. A value made of nothing else has no secret in it.
_ROLE_WORDS = frozenset(
    {"access", "api", "auth", "bearer", "bot", "client", "credential", "key", "oauth", "password", "refresh"}
    | {"relay", "secret", "service", "session", "token", "user", "webhook"}
)
# Words that only tell one test value from another.
_STATE_WORDS = frozenset(
    {"old", "new", "other", "first", "second", "next", "previous", "current", "expired", "stale", "rotated", "wrong"}
    | {"legacy"}
)
_LIVE_WORDS = frozenset({"prod", "production", "live", "real", "staging", "admin", "root", "master"})
_PART_RE = re.compile(r"(?P<word>[a-z]{1,12}|[A-Z]{1,12})(?P<suffix>[0-9]{0,3})|[0-9]{1,6}")
_UNREADABLE_RE = re.compile(r"[bcdfghjklmnpqrstvwxz]{5}|[aeiou]{4}|q(?!u)")

_REPEATED_CHARACTER_RE = re.compile(r"\s*\+\s*([\"'])[A-Za-z0-9]\1\s*\*\s*[0-9]+")
_JOINED_LITERAL_RE = re.compile(r"\s*[+.\\]?\s*[A-Za-z]{0,2}[\"'`]")


def is_test_surface(relative_path: Path) -> bool:
    """Return whether a path is a test file or sits in a test directory."""
    return bool({part.lower() for part in relative_path.parts[:-1]} & _TEST_PATH_PARTS) or bool(
        TEST_FILE_RE.search(relative_path.name)
    )


def is_complete_literal(content: str, start: int, end: int) -> bool:
    """Return whether a span is a whole quoted literal with no other literal joined to it.

    Padding such as ``+ "a" * 32`` repeats one character, so it adds no secret.
    """
    if start < 1 or content[start - 1] not in "\"'" or content[end : end + 1] != content[start - 1]:
        return False
    end += 1
    while padding := _REPEATED_CHARACTER_RE.match(content, end):
        end = padding.end()
    return _JOINED_LITERAL_RE.match(content, end) is None


def is_self_described_test_value(value: str) -> bool:
    """Recognize short readable values that say they are a stand-in, such as ``fake-bot-token``.

    Every part must read as a word or a short number, so a random value keeps
    its finding even when a label such as ``test`` is attached to it. Without a
    stand-in word, every word must be a plain role or state such as ``bot``,
    ``token`` or ``old``; ``token`` next to any other word proves nothing. An
    uppercase part must be a listed word, because random keys are often uppercase.
    """
    parts = [part for part in re.split(r"[-_.:]", value) if part]
    if len(value) > 48 or not 2 <= len(parts) <= 6:
        return False
    known = _STAND_IN_WORDS | _ROLE_WORDS | _STATE_WORDS
    words = set()
    suffixed = False
    for part in parts:
        match = _PART_RE.fullmatch(part)
        if match is None:
            return False
        if match["word"]:
            if match["word"].isupper() and match["word"].lower() not in known:
                return False
            words.add(match["word"].lower())
            suffixed = suffixed or bool(match["suffix"])
    if words & _LIVE_WORDS or any(_UNREADABLE_RE.search(word) for word in words):
        return False
    if words & _STAND_IN_WORDS:
        return True
    return len(words) >= 2 and bool(words & _ROLE_WORDS) and words <= _ROLE_WORDS | _STATE_WORDS and not suffixed
