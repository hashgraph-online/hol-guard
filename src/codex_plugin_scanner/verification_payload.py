"""Serialize verification outcomes for reports and the command line."""

from .verification_case import VerificationResult


def build_verification_payload(result: VerificationResult) -> dict[str, object]:
    payload: dict[str, object] = {
        "verify_pass": result.verify_pass,
        "workspace": result.workspace,
        "scope": result.scope,
        "cases": [
            {
                "component": case.component,
                "name": case.name,
                "passed": case.passed,
                "message": case.message,
                "classification": case.classification,
            }
            for case in result.cases
        ],
        "traces": [
            {
                "component": trace.component,
                "name": trace.name,
                "command": list(trace.command),
                "returncode": trace.returncode,
                "stdout": trace.stdout,
                "stderr": trace.stderr,
                **(
                    {"capturedStdoutBytes": trace.captured_stdout_bytes}
                    if trace.captured_stdout_bytes is not None
                    else {}
                ),
                **(
                    {"capturedStderrBytes": trace.captured_stderr_bytes}
                    if trace.captured_stderr_bytes is not None
                    else {}
                ),
                "timed_out": trace.timed_out,
                "protocolVersion": trace.protocol_version,
                "transport": trace.transport,
                "capabilities": list(trace.capabilities),
                "evidenceHash": trace.evidence_hash,
                **({"skillManifestSha256": trace.skill_manifest_sha256} if trace.skill_manifest_sha256 else {}),
                **({"skillSnapshot": trace.skill_snapshot.to_payload()} if trace.skill_snapshot else {}),
                **({"toolInventorySha256": trace.tool_inventory_sha256} if trace.tool_inventory_sha256 else {}),
                "redacted": trace.redacted,
                "evidenceType": trace.evidence_type,
                **({"discoveryComplete": trace.discovery_complete} if trace.discovery_complete is not None else {}),
                **({"rateLimit": trace.remote_rate_limit.to_payload()} if trace.remote_rate_limit else {}),
                **({"authorizationMetadata": trace.authorization_metadata} if trace.authorization_metadata else {}),
            }
            for trace in result.traces
        ],
    }
    if result.scope == "repository":
        payload["repository"] = {
            "marketplaceFile": result.marketplace_file,
            "localPluginCount": len(result.plugin_results),
        }
        payload["plugins"] = [
            {
                "name": plugin.plugin_name,
                "workspace": plugin.workspace,
                "verify_pass": plugin.verify_pass,
            }
            for plugin in result.plugin_results
        ]
        payload["skippedTargets"] = [
            {
                "name": skipped.name,
                "reason": skipped.reason,
                "sourcePath": skipped.source_path,
            }
            for skipped in result.skipped_targets
        ]
    return payload
