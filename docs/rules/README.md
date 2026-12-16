# Plugin Scanner Rule Guidance

Each heading below is a stable public anchor used by the scanner's JSON, Markdown, and SARIF reports.
The scanner reports the evidence location and confidence alongside the rule. A score does not grant permission
to run an integration. Review the evidence and apply the remediation before shipping a release.

## Manifest

### readme-missing
The project has no README describing the integration. Add setup, permissions, and safe-use instructions for
maintainers and users.

### plugin-json-missing
The host could not find the plugin manifest. Check the expected manifest path in the packaged release.
For a Codex plugin, include `.codex-plugin/plugin.json`.

### plugin-json-invalid
The portable plugin manifest cannot be parsed or does not satisfy the expected shape. Correct the manifest and rerun
the scanner.

### skills-dir-missing
The declared skills directory is missing. Remove the stale declaration or add the directory with valid skill files.

### skill-resource-unavailable
The scanner could not check the entire layout of `scripts/`, `references/` or `assets/`.
These folders are optional. If included, bundle regular files in readable directories.
Replace links or special files and exclude build output. Each folder has a limit of
4,096 entries across 32 levels of subdirectories. This check inspects file types,
including items without a Markdown link. It never runs scripts or reads asset contents.
The report marks coverage as partial and names only the affected folder and skill.

### skill-frontmatter-invalid
A skill document has invalid or incomplete frontmatter. Correct the field named in the finding.
For standalone skills, review the optional field constraints in the [Agent Skills specification](https://agentskills.io/specification#frontmatter).

### skill-optional-field-invalid
A skill bundled in a portable plugin has an optional field that other hosts may misread.
Use strings for `license`, `compatibility` and `allowed-tools`. Keep `compatibility` between 1 and 500 characters.
Use string keys and values in `metadata`, for example `version: '12'`. This advisory costs no points.
[Agent Skills optional fields](https://agentskills.io/specification#frontmatter)

### skill-local-reference-unavailable
A local Markdown link or image in a standalone `SKILL.md` has an invalid path or points to a missing or unbundled item.
Bundle the intended item with the skill and link to it as `references/guide.md` or another path relative to
the skill directory. The scanner checks existence and containment without reading the target or fetching
external links. The link check reports partial coverage when the Markdown body exceeds 64 KiB.

The separate instruction check also reviews up to 16 local Markdown documents linked directly
from each skill for requests to share secrets in chat. It reads up to 64 KiB per document and
reports the source link in `SKILL.md`. It skips images and external URLs, never follows a second
link, and marks the review incomplete if a document exceeds a limit or uses a symlink.
[Agent Skills file references](https://agentskills.io/specification#file-references)

## Security

### env-file-committed
An environment file is present in the shipped source. Remove secrets, add the file to ignore rules, and rotate any
exposed credential.

### security-md-missing
The project does not explain its security reporting path. Add a SECURITY.md with an actionable contact and scope.

### license-missing
The project has no discoverable license. Add the intended license before distributing the integration.

### hardcoded-secret
Secret-like material was found in source. Revoke and rotate the exposed credential, remove the literal from the
reported file, and load the replacement through an approved runtime secret store.

### runtime-credential-access
The integration reads a runtime credential. Confirm the access is required, scoped, and documented.

### gcloud-service-account-impersonation
The integration can impersonate a cloud service account. Restrict the target, require explicit authorization, and
document the permission boundary.

### dangerous-mcp-command
An MCP command can execute a risky operation. Make the command read-only or require an explicit, bounded approval.

### mcp-credential-path-access
An MCP server's arguments, working directory or environment name a credential file or directory, such as
`~/.aws/credentials` or `~/.ssh`. Remove the path from the server configuration and give the server a
dedicated credential scoped to the service it needs.

### mcp-config-invalid-json
The MCP configuration is not valid JSON. Correct it and rerun protocol discovery.

### mcp-remote-url-insecure
An MCP endpoint uses an insecure URL. Use HTTPS and verify the endpoint identity before connecting.

### risky-approval-default
The default approval behavior permits a risky action. Default to review and require an explicit opt-in for writes.

## Marketplace

### marketplace-json-invalid
The marketplace metadata is malformed. Correct the metadata and validate it against the marketplace contract.

### marketplace-name-missing
The marketplace entry has no stable name. Add the name used by maintainers and consumers.

### marketplace-plugins-missing
The marketplace entry does not identify its plugins. List each packaged integration explicitly.

### marketplace-source-missing
Give each bundled plugin a source object such as `{"source": "local", "path": "./plugins/digest"}`.

### marketplace-policy-missing
Give each plugin its own policy object describing installation and authentication.

### marketplace-policy-fields-missing
Set `policy.installation` and `policy.authentication` on each plugin. Place `category` beside `policy`.

### marketplace-unsafe-source
Use a source object such as `"source": {"source": "local", "path": "./plugins/digest"}`.
Verify that `source.path` starts with `./` and resolves inside the repository.

## Code quality

### dangerous-dynamic-execution
The package uses dynamic execution in a risky context. Replace it with constrained parsing or an allowlisted operation.

### shell-injection-pattern
Untrusted data reaches a shell command. Use argument arrays and validate values before execution.

## Operational security

### github-action-unpinned
An action is referenced by a mutable tag or branch. Keep the repository and any action subdirectory in the
reported `uses` field. Replace only the tag or branch after `@` with the full 40-character SHA of a reviewed
commit from that repository.

### github-actions-write-all
The workflow grants broad write permissions. Grant only the permissions required by each job.

### github-actions-untrusted-checkout
Untrusted pull-request code runs with a privileged checkout. Separate untrusted validation from privileged jobs.

### dependabot-missing
Dependency update automation is absent. Add a documented update workflow or explain the maintenance process.

### dependabot-github-actions-missing
GitHub Action dependency updates are absent. Enable update coverage for workflow dependencies.

### dependency-lockfile-missing
The package has no lockfile. Commit the ecosystem lockfile so releases are reproducible.

## Package checks

### manifest-fields
Open the manifest from the release archive. Check the field named in the report against the host's
expected type, spelling and format. For a portable package, run
`hol-guard plugin check --spec agent-plugins-1.0` from the package directory.

### package-contents
Compare declared paths with the files in the release. Verify that each local reference resolves inside
the package and that the scanner could read it. For a skipped archive, review the contents separately
and record the digest of the archive you inspected. A skipped file leaves a gap in scan coverage.

### dependency-inventory
The scanner counts declared component versions in CycloneDX 1.5–1.7 and
SPDX 2.2–2.3 JSON. It checks `bom.json`, `sbom.json`, `sbom.cdx.json`,
`sbom.spdx.json` and `hol-plugin-release-sbom.cdx.json` at the package root.
Each file is limited to 1 MiB and 4,096 components. Missing versions,
duplicate references and unreadable inventories leave coverage incomplete.
Regenerate the inventory from the release lockfile. Verify its digest against
the release attestation separately. This count gives no trust points and
does not establish schema conformance, authenticity or completeness.

### archive-inspection
For the first four bundled tar files (`.tar`, `.tgz`, `.tar.gz`) of up to
6 MiB each, the scanner asks the native worker to inspect a read-only copy
against its SHA-256 digest. Oversized inputs count toward the four attempts.
The worker checks paths, links, expansion limits and package manifest risks
without extracting files or running installation scripts. A lifecycle warning
identifies an installation step. Review what it does before installing.

The scanner reports these risks at package level to keep private member names
out of public reports. Check each tar file in the published release. Remove
unnecessary scripts, rebuild with regular files and verify dependency sources.
Structural checks leave the text coverage gap open. Other formats, unavailable
workers and unreadable inputs also leave coverage incomplete.

### skill-instructions
Review the flagged paragraph in `SKILL.md`. If it links to a guide, follow
the local link and review that guide. The scanner checks direct instructions
in both places without fetching remote documents. A finding identifies a
request in text. It does not establish that a tool ran or that data left the device.

Keep the user's tool choice and the host's permission checks in effect.
Explain downloads before running them. For uploads, show which files will go
where and ask for permission. Put examples of unsafe instructions in a fenced
code block or a quotation. Rerun the original scan after editing the skill.

### host-configuration
Check how the target host loads the reported command, hook or skill. Review the permissions and data
it needs before enabling it. Confirm the installed package uses the same declarations you reviewed.

### server-configuration
Check each MCP server entry against its selected transport. Review the executable and arguments for
local servers and the destination and authorization method for remote servers. Keep credentials out of
distributed settings. If an analyzer failed, rerun it and confirm it inspected the intended server.

## Skills and external analyzers

### analyzer-findings

If your Python server has no MCP configuration, the scanner can still recognize a literal FastMCP
startup in `server.py` or `main.py` at the project root or in `src/`. It checks the source without
launching the server. This does not verify the publisher, installed command, transport or runtime
behavior. For other layouts, include your actual MCP declaration so the scanner can locate the server.
Skill and MCP analyzer results are leads for review. Inspect the named file at the scanned revision.
Check whether the reported behavior is reachable and necessary. Compare the specific example in the
report with your implementation, then rerun the same analyzer and check that it covered the file.
For a suspected false positive, share the rule ID and a minimal synthetic reproduction. Keep original
instructions, configuration values and analyzer logs private.

### external-rule
This finding came from an analyzer that does not yet have a dedicated scanner rule page. Use the finding's evidence
location and remediation, then report missing guidance to the scanner maintainers.

### codexignore-missing
The project has no ignore policy for local scanner artifacts. Add one when local files must stay out of reports.

### cisco-scanner-unavailable
The required skill scan did not finish. If the analyzer is missing, install the
`hol-guard[cisco]` extra for your current Guard version in the environment that runs
`plugin-scanner`. Check that a local file is not shadowing the installed `skill_scanner` package.
For a timeout, check the runner's available resources. For a failed scan, check that the skill
files are readable and investigate the analyzer error locally. Rerun the original command with
`--cisco-skill-scan on` and confirm the report covers every expected skill.
