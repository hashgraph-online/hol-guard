"""Check the universal report's original label arrays before public projection."""

import hashlib
import json
from collections.abc import Mapping


def json_hash(value: object) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def public_observation(label: object) -> bool:
    """Only scanner-defined transport and MCP discovery labels are safe to replay."""
    return isinstance(label, str) and label in {
        "transport:stdio",
        "transport:streamable-http",
        "transport:runtime",
        "capability:tools",
        "capability:resources",
        "capability:prompts",
        "capability:logging",
        "capability:completions",
        "capability:tasks",
        "capability:extensions",
    }


def valid_snapshot(snapshot: Mapping[str, object]) -> bool:
    """Check consistency only. A matching digest cannot authenticate the reporter."""
    declared = snapshot.get("declared")
    observed = snapshot.get("observed")
    if not isinstance(declared, list) or not isinstance(observed, list):
        return False
    if len(declared) > 512 or len(observed) > 10 or not (declared or observed):
        return False
    if any(not isinstance(label, str) or not 0 < len(label) <= 512 for label in declared):
        return False
    if any(not isinstance(label, str) or len(label) > 512 or not public_observation(label) for label in observed):
        return False
    if "transport:stdio" in observed and snapshot.get("stdioDiscoveryVerified") is not True:
        return False
    return snapshot.get("digest") == json_hash({"declared": declared, "observed": observed})
