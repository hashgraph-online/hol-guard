"""Built-in rule registry for stable rule IDs and metadata."""

from __future__ import annotations

from codex_plugin_scanner.models import Severity
from codex_plugin_scanner.rules.analyzer_guidance import ANALYZER_GUIDANCE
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
    "SKILL_RESOURCE_UNAVAILABLE": "Bundle a regular file in scripts/ instead of linking outside the skill.",
    "PLUGIN_JSON_MISSING": (
        "Include plugin.json at the manifest path required by the target host and check the packaged copy."
    ),
    "README_MISSING": "Add a README with installation steps, required permissions and a read-only first run.",
    "SKILLS_DIR_MISSING": "Point the skills declaration at the bundled directory containing the skill folders.",
    "ENV_FILE_COMMITTED": (
        "Remove the tracked environment file, rotate exposed values and supply a template with empty fields."
    ),
    "CODEXIGNORE_MISSING": (
        "List local build output and private settings in the plugin ignore file and inspect the final bundle."
    ),
    "SECURITY_MD_MISSING": "Add SECURITY.md with a private reporting channel and the versions you support.",
    "LICENSE_MISSING": "Include the license text approved by the rights holders in the release archive.",
    "RUNTIME_CREDENTIAL_ACCESS": (
        "Request a read-only credential for the selected service only when the operation needs it."
    ),
    "GCLOUD_SERVICE_ACCOUNT_IMPERSONATION": (
        "Restrict impersonation to a named service account and require approval before switching identity."
    ),
    "DANGEROUS_MCP_COMMAND": "Launch the reviewed server executable directly with fixed, validated arguments.",
    "MCP_CONFIG_INVALID_JSON": (
        "Quote property names and validate the entire MCP configuration as JSON before discovery."
    ),
    "RISKY_APPROVAL_DEFAULT": "Keep the sandbox enabled and ask for approval before writing outside the workspace.",
    "MARKETPLACE_JSON_INVALID": "Validate marketplace.json with a JSON parser and check the top-level object.",
    "MARKETPLACE_NAME_MISSING": "Give the marketplace a stable name such as sample-tools in the top-level name field.",
    "MARKETPLACE_PLUGINS_MISSING": "List each bundled plugin as an object in the plugins array.",
    "MARKETPLACE_SOURCE_MISSING": (
        "Add a source object with source set to local and path set to ./plugins/digest for a bundled digest plugin."
    ),
    "MARKETPLACE_POLICY_MISSING": "Add a policy object to each entry describing installation and authentication.",
    "MARKETPLACE_POLICY_FIELDS_MISSING": (
        "Set policy.installation and policy.authentication on each plugin and include its category alongside policy."
    ),
    "MARKETPLACE_UNSAFE_SOURCE": (
        "Set source.source to local and source.path to ./plugins/digest for a digest plugin inside the repository."
    ),
    "DANGEROUS_DYNAMIC_EXECUTION": (
        "Parse the input as data and dispatch only to a fixed list of supported operations."
    ),
    "SHELL_INJECTION_PATTERN": (
        "Pass validated values as separate arguments to a fixed executable with shell parsing disabled."
    ),
    "GITHUB_ACTIONS_UNTRUSTED_CHECKOUT": (
        "Run pull request tests with read-only permissions and keep privileged jobs on trusted code."
    ),
    "DEPENDABOT_MISSING": "Add a Dependabot configuration with a weekly update schedule for the package directory.",
    "DEPENDABOT_GITHUB_ACTIONS_MISSING": (
        "Add a github-actions update entry for the repository root with a weekly schedule."
    ),
    "DEPENDENCY_LOCKFILE_MISSING": (
        "Commit the package manager's lockfile and verify a clean install uses the locked versions."
    ),
    "NPM_INSTALL_LIFECYCLE_SCRIPTS": (
        "Review install hooks and native build inputs such as binding.gyp before allowing installation."
    ),
    "NPM_DEPENDENCY_INSTALL_SCRIPTS": (
        "Find entries marked hasInstallScript in the lockfile and review each resolved package's install hooks."
    ),
    "CISCO-SCANNER-UNAVAILABLE": (
        "Restore the configured skill analyzer and rerun the scan to confirm it inspected the expected skills."
    ),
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
    "SKILL_OPTIONAL_FIELD_INVALID": (
        "Use strings for license, compatibility and allowed-tools. Quote metadata values such as version: '12'."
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
    "PLUGIN_JSON_MISSING": "Publish only a README where the host expects a manifest.",
    "README_MISSING": "Publish a launcher with no setup or permissions guide.",
    "SKILLS_DIR_MISSING": "Rename the skills folder and leave the old path in the manifest.",
    "ENV_FILE_COMMITTED": "Add an ignore rule while the populated environment file remains tracked.",
    "CODEXIGNORE_MISSING": "Package the entire working directory including local settings.",
    "SECURITY_MD_MISSING": "Ask reporters to share sensitive reproductions in public issues.",
    "LICENSE_MISSING": "Assume a public repository grants redistribution rights.",
    "RUNTIME_CREDENTIAL_ACCESS": "Load credentials for every connected service at startup.",
    "GCLOUD_SERVICE_ACCOUNT_IMPERSONATION": "Allow a request to choose any privileged service account.",
    "DANGEROUS_MCP_COMMAND": "Start a shell that runs a command supplied by a request.",
    "MCP_CONFIG_INVALID_JSON": "Leave a trailing comma in the server list and assume discovery covered it.",
    "RISKY_APPROVAL_DEFAULT": "Disable approval prompts for every new workspace.",
    "MARKETPLACE_JSON_INVALID": "Publish an unfinished plugins array with a missing closing bracket.",
    "MARKETPLACE_NAME_MISSING": "Name the individual plugins and leave the marketplace name empty.",
    "MARKETPLACE_PLUGINS_MISSING": "Put the plugin list only in the README.",
    "MARKETPLACE_SOURCE_MISSING": "Provide a display name without a source object.",
    "MARKETPLACE_POLICY_MISSING": "Put one policy at the root and omit the policy on every plugin.",
    "MARKETPLACE_POLICY_FIELDS_MISSING": "Set only the installation policy and omit the category.",
    "MARKETPLACE_UNSAFE_SOURCE": "Point the plugin source at a directory outside the repository.",
    "DANGEROUS_DYNAMIC_EXECUTION": "Evaluate a response string as program code.",
    "SHELL_INJECTION_PATTERN": "Interpolate a user-supplied filename into a shell command.",
    "GITHUB_ACTIONS_UNTRUSTED_CHECKOUT": "Run a contributor's build script in a privileged workflow.",
    "DEPENDABOT_MISSING": "Rely on occasional manual checks with no update schedule.",
    "DEPENDABOT_GITHUB_ACTIONS_MISSING": (
        "Configure updates for application dependencies alone and skip workflow actions."
    ),
    "DEPENDENCY_LOCKFILE_MISSING": "Resolve version ranges again during every release build.",
    "NPM_INSTALL_LIFECYCLE_SCRIPTS": "Assume an empty scripts field rules out a native build.",
    "NPM_DEPENDENCY_INSTALL_SCRIPTS": "Inspect only the root package and trust all dependency install hooks.",
    "CISCO-SCANNER-UNAVAILABLE": "Treat an unavailable analyzer as proof that the skills passed.",
    "PLUGIN_JSON_INVALID": "Ship a plugin manifest with a trailing comma after the final property.",
    "HARDCODED_SECRET": "Commit a real API token as a string in the plugin source.",
    "MCP_CREDENTIAL_PATH_ACCESS": "Give the MCP launcher the path to your personal SSH private key.",
    "GITHUB_ACTION_UNPINNED": "Use a third-party action at a mutable branch or version tag.",
    "SKILL_OPTIONAL_FIELD_INVALID": "Put numeric version: 12 in the metadata of a bundled skill.",
    "SKILL_LOCAL_REFERENCE_UNAVAILABLE": "Link to references/guide.md without including it in the skill bundle.",
    "SKILL_RESOURCE_UNAVAILABLE": "Link assets/ to a folder outside the distributed skill.",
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
        safe_example=_SAFE_EXAMPLES[rule_id],
        dangerous_example=_DANGEROUS_EXAMPLES[rule_id],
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
    return _SAFE_EXAMPLES.get(rule_id)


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
