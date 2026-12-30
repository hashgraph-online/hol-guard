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
# The film password that tests use to show a value is hidden.
_STAND_IN_VALUES = frozenset({"swordfish"})
# Words that only name what a value is for. A value made of nothing else has no secret in it.
_ROLE_WORDS = frozenset(
    {"access", "api", "auth", "bearer", "bot", "client", "credential", "key", "oauth", "password", "refresh"}
    | {"relay", "secret", "service", "session", "token", "user", "webhook"}
    | {"app", "cli", "env", "installation", "operator", "registry", "server", "tok", "value", "whsec"}
)
# Words that only tell one test value from another.
_STATE_WORDS = frozenset(
    {"old", "new", "other", "first", "second", "next", "previous", "current", "expired", "stale", "rotated", "wrong"}
    | {"legacy", "anything", "bad", "explicit", "good", "long", "shared", "short", "valid"}
)
# Words that join the others into a sentence, such as "value-that-must-not-escape".
_JOINING_WORDS = frozenset(
    {"a", "an", "at", "be", "character", "characters", "escape", "for", "from", "in", "is", "leak", "must", "never"}
    | {"not", "of", "only", "sent", "that", "the", "this", "to"}
)
_LIVE_WORDS = frozenset({"prod", "production", "live", "real", "staging", "admin", "root", "master"})
_KNOWN_WORDS = _STAND_IN_WORDS | _ROLE_WORDS | _STATE_WORDS | _JOINING_WORDS
# Phrases that say the same as one stand-in word.
_STAND_IN_PHRASE_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:made[-_]up|not[-_](?:a[-_])?real|e2e|abc123)(?![A-Za-z0-9])", re.IGNORECASE
)
_WHOLE_WORD_RE = re.compile(r"[a-z]{1,12}|[A-Z]{1,12}")
_PART_RE = re.compile(r"(?P<word>[a-z]{1,12}|[A-Z]{1,12})(?P<suffix>[0-9]{0,3})|[0-9]{1,6}")
_READABLE_WORD_RE = re.compile(
    r"[a-z]{1,3}|(?=[a-z]*[aeiouy])(?!.*[bcdfghjklmnpqrstvwxz]{4})(?!.*[aeiou]{4})(?!.*q(?!u))[a-z]{4,}"
)
_MAX_UNLISTED_LETTERS = 8
_MAX_DIGITS = 6
_PADDING_RE = re.compile(r"[ \t]*\+[ \t]*([\"'])[A-Za-z0-9]\1[ \t]*\*[ \t]*[0-9]+")
_VALUE_END_RE = re.compile(r"[ \t]*(?:\)[ \t]*)*(?P<end>[,;\]}]|(?<=[ \t])(?:#|//)|\r?\n|\Z)")
# Text has no named entries, so ``call(secret="...")["error"]`` reads what the call returned.
_CALL_RESULT_RE = re.compile(r"""\)(?:\["\w+"\]|\['\w+'\])+""")
_COMPARED_RE = re.compile(r"[ \t]*(?:[=!]=|(?:is|in|not)\b)")
_BLANKS_AND_COMMENTS_RE = re.compile(r"(?:\s|#[^\n]*|//[^\n]*)*")
_CONTINUATION_RE = re.compile(
    r"[A-Za-z]{0,2}[\"'`]|[+.%*&|?\\]|(?:or|and|in|is|not)\b|else\b(?!\s*(?:[:{]|if\b))"
    r"|if\b(?:[^\n]*\belse\b|[^\n:{(]*(?:\n|\Z))"
)
_LOOKAHEAD = 2048


def is_test_surface(relative_path: Path) -> bool:
    """Return whether a path is a test file or sits in a test directory."""
    return bool({part.lower() for part in relative_path.parts[:-1]} & _TEST_PATH_PARTS) or bool(
        TEST_FILE_RE.search(relative_path.name)
    )


def is_complete_literal(content: str, start: int, end: int) -> bool:
    """Return whether a span is a whole quoted literal that nothing else is added to.

    The value must reach a recognized end, so an unfamiliar expression keeps its
    finding. Padding such as ``+ "a" * 32`` repeats one character and adds no secret.
    """
    if start < 1 or content[start - 1] not in "\"'" or content[end : end + 1] != content[start - 1]:
        return False
    following = content[end + 1 : end + 1 + _LOOKAHEAD]
    result = _CALL_RESULT_RE.match(following)
    if result and _COMPARED_RE.match(following, result.end()):
        return True
    added = result or _PADDING_RE.match(following)
    return ends_a_value(content, end + 1 + (added.end() if added else 0))


def ends_a_value(content: str, after: int) -> bool:
    """Whether the text from ``after`` on closes a value without adding to it."""
    following = content[after : after + _LOOKAHEAD]
    value_end = _VALUE_END_RE.match(following)
    if value_end is None:
        return False
    if value_end["end"] and value_end["end"] in ",;]}":
        return True
    blanks = _BLANKS_AND_COMMENTS_RE.match(following, value_end.start("end"))
    position = blanks.end() if blanks else 0
    if position == len(following):
        return after + position == len(content)
    return _CONTINUATION_RE.match(following, position) is None


def is_readable_payload(payload: str) -> bool:
    """Whether the text after a provider prefix is only words, as in ``ghs_installation``.

    The caller also requires a payload too short for the provider to have issued it.
    """
    parts = re.split(r"[-_]", payload)
    return all(_WHOLE_WORD_RE.fullmatch(part) and _READABLE_WORD_RE.fullmatch(part.lower()) for part in parts)


def is_self_described_test_value(value: str) -> bool:
    """Recognize short readable values that say they are a stand-in, such as ``fake-bot-token``.

    Without a stand-in word, every word must be a plain role or state such as
    ``bot``, ``token`` or ``old``; ``token`` next to any other word proves
    nothing. With one, a few digits and readable letters may be unlisted, too few to
    hold a secret, so a random value labelled ``test`` keeps its finding.
    """
    if value.lower() in _STATE_WORDS | _STAND_IN_VALUES:
        return True
    parts = [part for part in re.split(r"[-_.:]", _STAND_IN_PHRASE_RE.sub("fake", value.rstrip("!"))) if part]
    if len(value) > 48 or not 2 <= len(parts) <= 7:
        return False
    if sum(character.isdigit() for character in value) > _MAX_DIGITS:
        return False
    words = set()
    unlisted = []
    suffixed = False
    for part in parts:
        match = _PART_RE.fullmatch(part)
        if match is None:
            return False
        if match["word"]:
            word = match["word"].lower()
            words.add(word)
            suffixed = suffixed or bool(match["suffix"])
            if word not in _KNOWN_WORDS:
                unlisted.append(match["word"])
    if words & _LIVE_WORDS:
        return False
    if words & _STAND_IN_WORDS:
        abbreviations = [word for word in unlisted if not set(word) & set("aeiouy")]
        if len(abbreviations) > 1 or len("".join(unlisted)) > _MAX_UNLISTED_LETTERS:
            return False
        return all(_READABLE_WORD_RE.fullmatch(word) for word in unlisted)
    return not unlisted and not suffixed and len(words) >= 2 and bool(words & _ROLE_WORDS)
