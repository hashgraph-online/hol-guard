"""Prepare one public verification summary for Action reports and comments."""

import json
from typing import cast

from .cli_ui import build_verification_text
from .quality_artifact_verification import shareable_verification
from .verification_case import VerificationResult


def prepare_verify_report(result: VerificationResult, output_format: str) -> tuple[dict[str, object], str]:
    """Keep local transcripts and marketplace identities out of shared output."""
    payload = shareable_verification(result)
    payload["scope"] = result.scope
    if result.scope == "repository":
        payload["repository"] = {
            "localPluginCount": len(result.plugin_results),
            "skippedTargetCount": len(result.skipped_targets),
        }
    for row in cast(list[dict[str, object]], payload["cases"]):
        row["message"] = "Passed" if row["passed"] else "Run verify locally for details."
    rendered = json.dumps(payload, indent=2) if output_format == "json" else build_verification_text(payload)
    return payload, rendered
