"""Benign universal report fixtures shared by release comparison tests."""

import hashlib
import json


def snapshot(observed: list[str], declared: list[str] | None = None) -> dict[str, object]:
    labels = {"declared": declared or [], "observed": observed}
    encoded = json.dumps(labels, sort_keys=True, separators=(",", ":")).encode()
    return {
        **labels,
        "digest": hashlib.sha256(encoded).hexdigest(),
        **({"stdioDiscoveryVerified": True} if "transport:stdio" in observed else {}),
    }


def release_payload(
    *,
    revision: str,
    score: int,
    findings: list[dict[str, str]],
    capabilities: list[str],
    score_version: str | None = "security-score.v3",
    coverage_percent: int = 100,
    fingerprint: str | None = None,
    artifact_kind: str = "plugin",
) -> dict[str, object]:
    return {
        "universal": {
            "schemaVersion": "universal-scan-result.v1",
            "artifact": {
                "artifactKind": artifact_kind,
                "sourceRevision": revision,
                "releaseVersion": revision,
                "packageDigest": None,
                "surfaces": ["mcp"],
            },
            "decision": {
                "securityScore": score,
                **({"scoreVersion": score_version} if score_version is not None else {}),
            },
            "coverage": {
                "coveragePercent": coverage_percent,
                **({"coverageFingerprint": fingerprint} if fingerprint is not None else {}),
            },
            "findings": findings,
            "capabilitySnapshot": snapshot(capabilities),
        },
    }
