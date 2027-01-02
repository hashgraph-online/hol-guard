"""Materialize redacted findings from the verified native static scanner receipt."""

from pathlib import Path

from ..models import Finding, Severity
from .security_wire import SecurityReceipt

_DESCRIPTIONS = {
    "gcloud_impersonation": (
        "A supported gcloud command requests an access token for another service account. "
        "Token minting requires the caller's impersonation permissions; those permissions, "
        "the target account's access and successful execution have not been verified."
    ),
    "gcloud": (
        "A supported gcloud command requests an access token using the runtime identity. "
        "Available credentials, effective permissions and token scope have not been verified."
    ),
    "environment": (
        "A supported shell assignment reads an environment variable with a credential-related "
        "source or destination name. Runtime contents and effective permissions have not been verified."
    ),
}
_COVERAGE = {
    "size_limit": "This file exceeds the source size limit for Python credential read analysis.",
    "parse_or_fact_limit": "The scanner could not parse this Python file for credential reads.",
    "parsed": "The scanner reached its limit for analyzing calls in this file.",
}


def runtime_findings_from_receipt(path: Path, receipt: SecurityReceipt) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    file_path = path.as_posix()
    for row in receipt["shell_findings"]:
        impersonation = row["kind"] == "gcloud_impersonation"
        findings.append(
            Finding(
                rule_id="GCLOUD_SERVICE_ACCOUNT_IMPERSONATION" if impersonation else "RUNTIME_CREDENTIAL_ACCESS",
                severity=Severity.MEDIUM if impersonation else Severity.LOW,
                category="security",
                title="Service-account impersonation requested" if impersonation else "Runtime credential access",
                description=_DESCRIPTIONS[row["kind"]],
                remediation=(
                    "Review the agent's shell access, credential handling, identity grants and effective scope. "
                    "Use the least privilege required; a clean embedded-secret check does not prove limited access."
                ),
                file_path=file_path,
                line_number=row["line"],
            )
        )
    # Preserve distinct kinds and locations; identical shell capability rows
    # can result from equivalent branches on one line.
    findings = list(dict.fromkeys(findings))
    findings.extend(
        Finding(
            rule_id="RUNTIME_CREDENTIAL_ACCESS",
            severity=Severity.LOW,
            category="security",
            title="Runtime credential access",
            description="Python reads an environment variable named like a credential. Its value is unknown.",
            remediation="Check where the value goes. Keep credentials out of exports, logs and responses.",
            file_path=file_path,
            line_number=line,
        )
        for line in receipt["python_lines"]
    )
    if receipt["python_incomplete"]:
        findings.append(
            Finding(
                rule_id="PYTHON_CREDENTIAL_READ_COVERAGE_LIMIT",
                severity=Severity.INFO,
                category="security",
                title="Python credential read analysis incomplete",
                description=_COVERAGE[receipt["python_state"]],
                remediation="Review this file for credential reads and where their values go.",
                file_path=file_path,
            )
        )
    return tuple(findings)
