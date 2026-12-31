"""Examples for package diagnostics that have no independent scoring weight."""

from typing import NamedTuple

from .guidance_table import guidance_table


class PackageGuidance(NamedTuple):
    section: str
    safe_example: str
    dangerous_example: str


PACKAGE_GUIDANCE = {rule: PackageGuidance(*guide) for rule, guide in guidance_table()["package"].items()}
