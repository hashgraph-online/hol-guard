"""A single verification check shared by the scanner's probes."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class VerificationCase:
    component: str
    name: str
    passed: bool
    message: str
    classification: str = "pass"
