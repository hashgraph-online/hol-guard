"""Gemini ecosystem checks."""

from __future__ import annotations

import importlib
import sys
from typing import TYPE_CHECKING

if TYPE_CHECKING or sys.version_info >= (3, 11):
    import tomllib
else:
    tomllib = importlib.import_module("tomli")

from ..ecosystems.types import NormalizedPackage
from ..models import CheckResult
from .category_native import CheckContract
from .category_observed_binding import require_observed_checks
from .category_page import run_paged_category
from .gemini_category_binding import gemini_bindings
from .gemini_category_facts import GeminiObservation, prepare_gemini_observation
from .gemini_chunked import project_chunked


def _contracts(observation: GeminiObservation) -> tuple[CheckContract, ...]:
    contracts = (
        CheckContract(
            "Gemini manifest required fields",
            5,
            {
                "GEMINI_FIELD_MISSING_NAME": "medium",
                "GEMINI_FIELD_MISSING_VERSION": "medium",
                "GEMINI_VERSION_BAD_SEMVER": "low",
            },
        ),
        CheckContract(
            "Gemini command TOML files parse",
            5,
            {"GEMINI_COMMAND_TOML_INVALID": "medium"},
            applicable=bool(observation.command_valid),
        ),
        CheckContract(
            "Gemini context and MCP shape",
            5,
            {
                "GEMINI_CONTEXT_FILE_UNSAFE": "medium",
                "GEMINI_CONTEXT_FILE_MISSING": "low",
                "GEMINI_MCP_SERVERS_INVALID": "medium",
                "GEMINI_EXCLUDE_TOOLS_INVALID": "low",
            },
        ),
    )
    if observation.hooks_incomplete:
        contracts += (
            CheckContract(
                "Gemini extension hook configuration", 0, {"GEMINI_HOOKS_UNCHECKED": "info"}, completed=False
            ),
        )
    if observation.mcp == "object":
        contracts += (
            CheckContract(
                "MCP remote transports are hardened",
                4,
                {"MCP_REMOTE_URL_INSECURE": "high"},
                finding_category="security",
                applicable=bool(observation.transport_hardened),
            ),
        )
    return contracts


def run_gemini_checks(package: NormalizedPackage) -> tuple[CheckResult, ...]:
    """Project the complete category from a single captured observation."""
    observation = prepare_gemini_observation(package, tomllib.loads)
    facts, slots = observation.request()
    contracts = _contracts(observation)
    result = (
        project_chunked(facts, slots, contracts)
        if max(len(observation.command_valid), len(observation.transport_hardened)) > 8192
        else run_paged_category("gemini", facts, slots, contracts)
    )
    require_observed_checks(result, gemini_bindings(facts, slots))
    return result
