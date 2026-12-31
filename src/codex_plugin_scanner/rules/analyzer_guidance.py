"""Public report guidance for known analyzer IDs. Never copy analyzer prose into examples."""

from typing import NamedTuple

from .guidance_table import guidance_table


class AnalyzerGuidance(NamedTuple):
    summary: str
    remediation: str
    safe_example: str
    dangerous_example: str


ANALYZER_GUIDANCE = {rule: AnalyzerGuidance(*guide) for rule, guide in guidance_table()["analyzer"].items()}
