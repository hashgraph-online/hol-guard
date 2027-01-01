"""Built-in rule registry for stable rule IDs and metadata."""

from __future__ import annotations

from codex_plugin_scanner.models import Severity
from codex_plugin_scanner.rules.analyzer_guidance import ANALYZER_GUIDANCE
from codex_plugin_scanner.rules.guidance_table import guidance_table
from codex_plugin_scanner.rules.package_guidance import PACKAGE_GUIDANCE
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

# The report text and published destinations belong to the same immutable,
# digest-pinned contract used by the Rust rule-guidance projection. Rule
# categories, scoring weights and fixer authority stay in this registry.
_DOC_ROOT = guidance_table()["docs_root"]
_PUBLISHED_RULE_LINKS_BY_ID = dict(guidance_table()["published"])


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
    safe_example, dangerous_example, docs_url, report_fixable = guidance_table()["specs"][rule_id]
    if report_fixable is not fixable:
        raise ValueError("Rule guidance and registered fixer authority disagree.")
    return RuleSpec(
        rule_id=rule_id,
        category=category,
        default_severity=severity,
        weight=weight,
        docs_slug=docs_slug,
        description=f"{title} was detected.",
        remediation=f"Review and remediate {title.lower()}.",
        docs_url=docs_url,
        fixable=fixable,
        safe_example=safe_example,
        dangerous_example=dangerous_example,
    )


RULE_SPECS: tuple[RuleSpec, ...] = (
    _rule("PLUGIN_JSON_MISSING", "manifest", Severity.HIGH, 5, "plugin-json-missing"),
    _rule("PLUGIN_JSON_INVALID", "manifest", Severity.HIGH, 5, "plugin-json-invalid"),
    _rule("README_MISSING", "best-practices", Severity.LOW, 3, "readme-missing", fixable=True),
    _rule("SKILLS_DIR_MISSING", "best-practices", Severity.MEDIUM, 4, "skills-dir-missing"),
    _rule("SKILL_RESOURCE_UNAVAILABLE", "best-practices", Severity.LOW, 0, "skill-resource-unavailable"),
    _rule("SKILL_FRONTMATTER_INVALID", "best-practices", Severity.MEDIUM, 4, "skill-frontmatter-invalid"),
    _rule("SKILL_OPTIONAL_FIELD_INVALID", "best-practices", Severity.LOW, 0, "skill-optional-field-invalid"),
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
    if guide := PACKAGE_GUIDANCE.get(rule_id) or ANALYZER_GUIDANCE.get(rule_id):
        return guide.safe_example
    spec = get_rule_spec(rule_id)
    return spec.safe_example if spec is not None else None


def get_rule_docs_url(rule_id: str) -> str:
    """Return a public guidance URL for a registered or known external rule."""

    spec = get_rule_spec(rule_id)
    if spec is not None:
        return spec.docs_url
    published_slug = _PUBLISHED_RULE_LINKS_BY_ID.get(rule_id)
    if published_slug is not None:
        return f"{_DOC_ROOT}/{published_slug}.md"
    if guide := PACKAGE_GUIDANCE.get(rule_id):
        return f"{_DOC_ROOT}/README.md#{guide.section}"
    if rule_id in ANALYZER_GUIDANCE:
        return f"{_DOC_ROOT}/README.md#analyzer-findings"
    return f"{_DOC_ROOT}/README.md#external-rule"


def has_rule_spec(rule_id: str) -> bool:
    return rule_id in _RULES_BY_ID
