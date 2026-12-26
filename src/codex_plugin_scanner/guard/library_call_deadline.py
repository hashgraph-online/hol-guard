"""What the daemon said about the current resident library request."""

from collections.abc import Callable
from contextvars import ContextVar

LIBRARY_CALL_DEADLINE: ContextVar[float | None] = ContextVar("library_call_deadline", default=None)
AFTER_LIBRARY_REPLY: ContextVar[list[Callable[[], None]] | None] = ContextVar("after_library_reply", default=None)
# The daemon still holds an earlier hook's evidence, so this hook's evidence must join that queue.
EVIDENCE_PENDING: ContextVar[bool] = ContextVar("evidence_pending", default=False)
