"""The current context's native client failure code, and the first one a caller saw."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar, Token


class FailureCodeVar:
    """A context variable for a privacy-safe failure code.

    A later request in the same context, such as rendering the refusal for an
    unavailable runtime, replaces the code. ``first_failure`` keeps the first
    code set while it is open, so a caller can still report what failed first.
    """

    def __init__(self, name: str) -> None:
        self._code: ContextVar[str | None] = ContextVar(name, default=None)
        self._first: ContextVar[list[str] | None] = ContextVar(f"{name}_first", default=None)

    def get(self) -> str | None:
        return self._code.get()

    def set(self, code: str | None) -> Token[str | None]:
        first = self._first.get()
        if code and first is not None and not first:
            first.append(code)
        return self._code.set(code)

    def reset(self, token: Token[str | None]) -> None:
        self._code.reset(token)

    @contextmanager
    def first_failure(self) -> Iterator[list[str]]:
        seen: list[str] = []
        token = self._first.set(seen)
        try:
            yield seen
        finally:
            self._first.reset(token)
