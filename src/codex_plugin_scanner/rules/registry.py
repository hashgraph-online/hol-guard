"""Built-in rule registry for stable rule IDs and metadata."""

from __future__ import annotations

from codex_plugin_scanner.models import Severity
from codex_plugin_scanner.rules.specs import RuleSpec

CATEGORY_WEIGHTS: dict[str, int] = {
    "manifest": 31,
    "security": 16,
    "operational-security": 18,
    "best-practices": 15,
    "marketplace": 11,
    "skill-security": 9,
    "code-quality": 10,
}

_DOC_ROOT = "https://github.com/hashgraph-online/hol-guard/blob/main/docs/rules"
_PUBLISHED_RULE_DOCS = {
    "gcloud-service-account-impersonation",
    "runtime-credential-access",
    "npm-install-lifecycle-scripts",
    "npm-dependency-install-scripts",
    "uninspected-packaged-binary",
}
_PUBLISHED_RULE_LINKS_BY_ID = {
    "UNINSPECTED_PACKAGED_BINARY": "uninspected-packaged-binary",
}
_SAFE_EXAMPLES = {
    "PLUGIN_JSON_INVALID": (
        "Correct the JSON syntax at the reported location, then rerun the scanner on the plugin manifest."
    ),
    "HARDCODED_SECRET": (
        "Revoke and rotate the exposed credential, remove the literal from the reported file, "
        "and load the replacement from an approved runtime secret store."
    ),
    "MCP_CREDENTIAL_PATH_ACCESS": (
        "Remove the credential file or directory from the server's arguments, working directory, or environment. "
        "Use a dedicated credential scoped to the service the server needs."
    ),
    "GITHUB_ACTION_UNPINNED": (
        "Keep the repository and any action subdirectory in the reported uses field. Replace only the tag "
        "or branch after @ with a reviewed full 40-character commit SHA from that repository."
    ),
    "SKILL_LOCAL_REFERENCE_UNAVAILABLE": (
        "Bundle the referenced file inside the skill directory and link to it as references/guide.md."
    ),
    "SKILL_FRONTMATTER_INVALID": (
        "Edit the reported SKILL.md. Use a name that matches its directory and provide a nonempty description. "
        "For example, use name: summarize for a skill in a summarize directory."
    ),
    "MCP_REMOTE_URL_INSECURE": (
        "Use the server's verified HTTPS endpoint, such as https://mcp.example/mcp, without credentials in the URL. "
        "Reserve HTTP for loopback development."
    ),
    "GITHUB_ACTIONS_WRITE_ALL": (
        "Set contents: read for a checkout-only job and grant additional scopes only to jobs that need them."
    ),
}
_DANGEROUS_EXAMPLES = {
    "PLUGIN_JSON_INVALID": "Ship a plugin manifest with a trailing comma after the final property.",
    "HARDCODED_SECRET": "Commit a real API token as a string in the plugin source.",
    "MCP_CREDENTIAL_PATH_ACCESS": "Give the MCP launcher the path to your personal SSH private key.",
    "GITHUB_ACTION_UNPINNED": "Use a third-party action at a mutable branch or version tag.",
    "SKILL_LOCAL_REFERENCE_UNAVAILABLE": "Link to references/guide.md without including it in the skill bundle.",
    "SKILL_FRONTMATTER_INVALID": "Set the name to summarize when the skill is installed in a directory named digest.",
    "MCP_REMOTE_URL_INSECURE": "Use plain HTTP for an external MCP server that receives credentials or user data.",
    "GITHUB_ACTIONS_WRITE_ALL": "Grant write access to all scopes on a workflow that only checks out source.",
}


def _rule(
    rule_id: str,
    category: str,
    severity: Severity,
    weight: int,
    docs_slug: str,
    *,
    fixable: bool = False,
) -> RuleSpec:
    title = rule_id.replace("_", " ").replace("-", " ").title()
    return RuleSpec(
        rule_id=rule_id,
        category=category,
        default_severity=severity,
        weight=weight,
        docs_slug=docs_slug,
        description=f"{title} was detected.",
        remediation=f"Review and remediate {title.lower()}.",
        docs_url=(
            f"{_DOC_ROOT}/{docs_slug}.md" if docs_slug in _PUBLISHED_RULE_DOCS else f"{_DOC_ROOT}/README.md#{docs_slug}"
        ),
        fixable=fixable,
        safe_example=_SAFE_EXAMPLES.get(
            rule_id, f"Use a documented safe configuration that avoids {title.lower()}, then rerun the scanner."
        ),
        dangerous_example=_DANGEROUS_EXAMPLES.get(
            rule_id, f"Ship with {title.lower()} present or enabled without reviewing its impact."
        ),
    )


RULE_SPECS: tuple[RuleSpec, ...] = (
    _rule("PLUGIN_JSON_MISSING", "manifest", Severity.HIGH, 5, "plugin-json-missing"),
    _rule("PLUGIN_JSON_INVALID", "manifest", Severity.HIGH, 5, "plugin-json-invalid"),
    _rule("README_MISSING", "best-practices", Severity.LOW, 3, "readme-missing", fixable=True),
    _rule("SKILLS_DIR_MISSING", "best-practices", Severity.MEDIUM, 4, "skills-dir-missing"),
    _rule("SKILL_FRONTMATTER_INVALID", "best-practices", Severity.MEDIUM, 4, "skill-frontmatter-invalid"),
    _rule("SKILL_LOCAL_REFERENCE_UNAVAILABLE", "best-practices", Severity.LOW, 0, "skill-local-reference-unavailable"),
    _rule("ENV_FILE_COMMITTED", "best-practices", Severity.HIGH, 5, "env-file-committed"),
    _rule("CODEXIGNORE_MISSING", "best-practices", Severity.LOW, 3, "codexignore-missing", fixable=True),
    _rule("SECURITY_MD_MISSING", "security", Severity.MEDIUM, 3, "security-md-missing", fixable=True),
    _rule("LICENSE_MISSING", "security", Severity.MEDIUM, 3, "license-missing", fixable=True),
    _rule("HARDCODED_SECRET", "security", Severity.CRITICAL, 7, "hardcoded-secret"),
    _rule("RUNTIME_CREDENTIAL_ACCESS", "security", Severity.LOW, 0, "runtime-credential-access"),
    _rule(
        "GCLOUD_SERVICE_ACCOUNT_IMPERSONATION", "security", Severity.MEDIUM, 0, "gcloud-service-account-impersonation"
    ),
    _rule("DANGEROUS_MCP_COMMAND", "security", Severity.HIGH, 4, "dangerous-mcp-command"),
    _rule("MCP_CREDENTIAL_PATH_ACCESS", "security", Severity.HIGH, 0, "mcp-credential-path-access"),
    _rule("MCP_CONFIG_INVALID_JSON", "security", Severity.HIGH, 4, "mcp-config-invalid-json"),
    _rule("MCP_REMOTE_URL_INSECURE", "security", Severity.HIGH, 4, "mcp-remote-url-insecure"),
    _rule("RISKY_APPROVAL_DEFAULT", "security", Severity.MEDIUM, 2, "risky-approval-default"),
    _rule("MARKETPLACE_JSON_INVALID", "marketplace", Severity.HIGH, 5, "marketplace-json-invalid"),
    _rule("MARKETPLACE_NAME_MISSING", "marketplace", Severity.MEDIUM, 5, "marketplace-name-missing"),
    _rule("MARKETPLACE_PLUGINS_MISSING", "marketplace", Severity.HIGH, 5, "marketplace-plugins-missing"),
    _rule("MARKETPLACE_SOURCE_MISSING", "marketplace", Severity.MEDIUM, 5, "marketplace-source-missing"),
    _rule("MARKETPLACE_POLICY_MISSING", "marketplace", Severity.MEDIUM, 5, "marketplace-policy-missing"),
    _rule("MARKETPLACE_POLICY_FIELDS_MISSING", "marketplace", Severity.MEDIUM, 4, "marketplace-policy-fields-missing"),
    _rule("MARKETPLACE_UNSAFE_SOURCE", "marketplace", Severity.HIGH, 3, "marketplace-unsafe-source"),
    _rule("DANGEROUS_DYNAMIC_EXECUTION", "code-quality", Severity.HIGH, 5, "dangerous-dynamic-execution"),
    _rule("SHELL_INJECTION_PATTERN", "code-quality", Severity.HIGH, 5, "shell-injection-pattern"),
    _rule("GITHUB_ACTION_UNPINNED", "operational-security", Severity.HIGH, 5, "github-action-unpinned"),
    _rule("GITHUB_ACTIONS_WRITE_ALL", "operational-security", Severity.HIGH, 5, "github-actions-write-all"),
    _rule(
        "GITHUB_ACTIONS_UNTRUSTED_CHECKOUT",
        "operational-security",
        Severity.HIGH,
        4,
        "github-actions-untrusted-checkout",
    ),
    _rule("DEPENDABOT_MISSING", "operational-security", Severity.LOW, 2, "dependabot-missing"),
    _rule(
        "DEPENDABOT_GITHUB_ACTIONS_MISSING",
        "operational-security",
        Severity.LOW,
        2,
        "dependabot-github-actions-missing",
    ),
    _rule("DEPENDENCY_LOCKFILE_MISSING", "operational-security", Severity.MEDIUM, 2, "dependency-lockfile-missing"),
    _rule("NPM_INSTALL_LIFECYCLE_SCRIPTS", "operational-security", Severity.INFO, 0, "npm-install-lifecycle-scripts"),
    _rule("NPM_DEPENDENCY_INSTALL_SCRIPTS", "operational-security", Severity.INFO, 0, "npm-dependency-install-scripts"),
    _rule("CISCO-SCANNER-UNAVAILABLE", "skill-security", Severity.LOW, 3, "cisco-scanner-unavailable"),
)

_RULES_BY_ID: dict[str, RuleSpec] = {rule.rule_id: rule for rule in RULE_SPECS}


def list_rule_specs() -> tuple[RuleSpec, ...]:
    return RULE_SPECS


def get_rule_spec(rule_id: str) -> RuleSpec | None:
    return _RULES_BY_ID.get(rule_id)


def get_rule_safe_example(rule_id: str) -> str | None:
    return _SAFE_EXAMPLES.get(rule_id)


def get_rule_docs_url(rule_id: str) -> str:
    """Return a public guidance URL for a registered or known external rule."""

    spec = get_rule_spec(rule_id)
    if spec is not None:
        return spec.docs_url
    published_slug = _PUBLISHED_RULE_LINKS_BY_ID.get(rule_id)
    if published_slug is not None:
        return f"{_DOC_ROOT}/{published_slug}.md"
    return f"{_DOC_ROOT}/README.md#external-rule"


def has_rule_spec(rule_id: str) -> bool:
    return rule_id in _RULES_BY_ID
