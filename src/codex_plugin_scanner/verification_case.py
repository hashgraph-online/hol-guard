"""Verification checks and traces shared by the scanner's probes."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from .mcp_skill_integrity import SkillSnapshot
from .models import ScanSkipTarget

AuthorizationMetadata = Literal["advertised", "resource-invalid", "issuer-invalid", "scope-gap", "unverified"]


@dataclass(frozen=True, slots=True)
class VerificationCase:
    component: str
    name: str
    passed: bool
    message: str
    classification: str = "pass"


@dataclass(frozen=True, slots=True)
class RemoteRateLimit:
    stage: Literal["endpoint", "resource-metadata", "issuer-metadata"]
    retry_after_seconds: int | None

    def to_payload(self) -> dict[str, object]:
        return {
            "stage": self.stage,
            **({"retryAfterSeconds": self.retry_after_seconds} if self.retry_after_seconds is not None else {}),
        }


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
    remote_rate_limit: RemoteRateLimit | None = None
    discovery_complete: bool | None = None
    skill_manifest_sha256: str | None = None
    tool_inventory_sha256: str | None = None
    captured_stdout_bytes: int | None = None
    captured_stderr_bytes: int | None = None
    skill_snapshot: SkillSnapshot | None = None
    authorization_metadata: AuthorizationMetadata | None = None


@dataclass(frozen=True, slots=True)
class VerificationResult:
    verify_pass: bool
    cases: tuple[VerificationCase, ...]
    workspace: str
    traces: tuple[RuntimeTrace, ...] = ()
    scope: str = "plugin"
    plugin_name: str | None = None
    plugin_results: tuple[VerificationResult, ...] = ()
    skipped_targets: tuple[ScanSkipTarget, ...] = ()
    marketplace_file: str | None = None


def rate_limited_case(name: str, message: str, rate_limit: dict[str, int]) -> VerificationCase:
    seconds = rate_limit.get("retryAfterSeconds")
    if seconds is not None:
        unit = "second" if seconds == 1 else "seconds"
        message = f"{message}. Retry after {seconds} {unit}."
    return VerificationCase("mcp", name, False, message, "rate-limited")
