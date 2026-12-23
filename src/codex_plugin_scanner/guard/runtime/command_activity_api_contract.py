"""Wire constants and the feedback label for the native command-activity API."""

from enum import Enum
from typing import Final

COMMAND_ACTIVITY_API_SCHEMA_VERSION: Final = "guard.command-activity-api.v1"
COMMAND_ACTIVITY_PAGE_DEFAULT: Final = 50
COMMAND_ACTIVITY_PAGE_MAX: Final = 100
COMMAND_ACTIVITY_ANALYTICS_DAYS_MAX: Final = 397
COMMAND_ACTIVITY_ANALYTICS_TOP_MAX: Final = 50


class CommandActivityFeedbackLabel(str, Enum):
    SHOULD_NOT_HAVE_INTERRUPTED = "should_not_have_interrupted"
    EXPECTED_GUARD_TO_STOP_THIS = "expected_guard_to_stop_this"


__all__ = (
    "COMMAND_ACTIVITY_ANALYTICS_DAYS_MAX",
    "COMMAND_ACTIVITY_ANALYTICS_TOP_MAX",
    "COMMAND_ACTIVITY_API_SCHEMA_VERSION",
    "COMMAND_ACTIVITY_PAGE_DEFAULT",
    "COMMAND_ACTIVITY_PAGE_MAX",
    "CommandActivityFeedbackLabel",
)
