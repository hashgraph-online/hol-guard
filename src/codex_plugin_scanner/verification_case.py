"""Verification checks and traces shared by the scanner's probes."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class VerificationCase:
    component: str
    name: str
    passed: bool
    message: str
    classification: str = "pass"


@dataclass(frozen=True, slots=True)
class RuntimeTrace:
    component: str
    name: str
    command: tuple[str, ...]
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool = False
    protocol_version: str | None = None
    transport: str | None = None
    capabilities: tuple[str, ...] = ()
    evidence_hash: str | None = None
    redacted: bool = True
    evidence_type: str = "behavior"


def rate_limited_case(name: str, message: str, rate_limit: dict[str, int]) -> VerificationCase:
    seconds = rate_limit.get("retryAfterSeconds")
    if seconds is not None:
        unit = "second" if seconds == 1 else "seconds"
        message = f"{message}. Retry after {seconds} {unit}."
    return VerificationCase("mcp", name, False, message, "rate-limited")
