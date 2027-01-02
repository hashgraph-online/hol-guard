# HOL AI Plugin Scanner GitHub Action

[![Latest Release](https://img.shields.io/github/v/release/hashgraph-online/ai-plugin-scanner-action?display_name=tag)](https://github.com/hashgraph-online/ai-plugin-scanner-action/releases/latest)
[![Marketplace Repository](https://img.shields.io/badge/github-marketplace_repo-0A84FF)](https://github.com/hashgraph-online/ai-plugin-scanner-action)
[![Compatibility Alias](https://img.shields.io/badge/compat-hol--codex--plugin--scanner--action-6b7280)](https://github.com/hashgraph-online/hol-codex-plugin-scanner-action)
[![Source of Truth](https://img.shields.io/badge/source-hol--guard-111827)](https://github.com/hashgraph-online/hol-guard/tree/main/action)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](https://github.com/hashgraph-online/hol-guard/blob/main/LICENSE)

| ![HOL Logo](https://hol.org/brand/Logo_Whole_Dark.png) | Marketplace-ready GitHub Action for scanning AI plugin repositories across Codex, Claude, Gemini, and OpenCode ecosystems for security, publishability, runtime readiness, and trust signals. The action emits structured reports, SARIF, policy results, and submission metadata while staying aligned to the main scanner release train.<br><br>[Latest Release](https://github.com/hashgraph-online/ai-plugin-scanner-action/releases/latest)<br>[Marketplace Repository](https://github.com/hashgraph-online/ai-plugin-scanner-action)<br>[Compatibility Alias](https://github.com/hashgraph-online/hol-codex-plugin-scanner-action)<br>[Scanner Source of Truth](https://github.com/hashgraph-online/hol-guard/tree/main/action)<br>[Report an Issue](https://github.com/hashgraph-online/hol-guard/issues) |
| :--- | :--- |

This repository is the canonical Marketplace-facing wrapper for the scanner action. The hol-guard repository remains the source of truth, while this published action bundle keeps the required root `action.yml` layout for GitHub Marketplace.

The legacy action slug `hashgraph-online/hol-codex-plugin-scanner-action@v1` remains supported as a compatibility alias for existing workflows. New integrations should use `hashgraph-online/ai-plugin-scanner-action` pinned to an immutable release tag or commit SHA as described in [Pinning and supply-chain hygiene](#pinning-and-supply-chain-hygiene).

The default Marketplace install path uses an exact `plugin-scanner` PyPI release, verifies its PyPI provenance against `hashgraph-online/hol-guard`, and only then installs it. Dependency resolution is fully hash-locked: the runtime dependency closure, the optional Cisco scanner closure, and `pypi-attestations` itself are each installed from committed `--require-hashes` lockfiles, and the reviewed wheel is installed with `--no-deps` only after its SHA-256 and PyPI provenance are verified. After installation, the default `scan`, `lint`, and offline `verify` paths operate on local repository content only, and env-configured external analyzer credentials (`MCP_SCANNER_API_KEY`, `MCP_SCANNER_LLM_API_KEY`) are removed from the scan environment unless `online` is enabled. Live network probing and submission automation remain explicit opt-in features.

Advanced distribution paths are available when you need them:

- `install_source: local` is the explicit dogfood path for `uses: ./action` inside the source repo.
- `ghcr.io/hashgraph-online/hol-guard` is the container distribution for enterprise runners that prefer a reviewed OCI image over runtime package installation.

## Find scanned plugins

Public plugin repositories can be listed in the [HOL Plugins marketplace](https://hol.org/registry/plugins?utm_source=hol_marketplace&utm_medium=plugins_github_action). Each listing shows its latest scan, trust evidence and install steps for every supported runtime. Claiming your own listing is free.

## Usage

```yaml
- name: Scan AI Plugin Repository
  uses: hashgraph-online/ai-plugin-scanner-action@v1
  with:
    plugin_dir: "./my-plugin"
    min_score: 70
    fail_on_severity: high
```

## Pinning and supply-chain hygiene

Every release of this action is published with an immutable version tag (`v1.x.y`) plus the floating `v1` major tag. The primary usage example in the published action repository is rewritten to that release's immutable tag at publication time; the examples below keep illustrative pins. Pin the release exactly, or resolve it to a full commit SHA for the strictest form:

```yaml
# Recommended: full commit SHA
# gh api repos/hashgraph-online/ai-plugin-scanner-action/commits/v1.0.0 --jq .sha
- uses: hashgraph-online/ai-plugin-scanner-action@<full-commit-sha>

# Acceptable: immutable release tag (never re-pointed after publication)
- uses: hashgraph-online/ai-plugin-scanner-action@v1.0.0
```

Security-conscious consumers should prefer the commit-SHA form, the same guidance GitHub publishes for all third-party actions. The scanner package installed by the action is already content-addressed: `scanner-version.txt` pins the exact PyPI release, `scanner-sha256.txt` pins the wheel digest checked after download, and `pypi-attestations` verifies the wheel's PyPI provenance against this repository before installation.

## Inputs

| Input | Description | Default |
|-------|-------------|---------|
| `plugin_dir` | Path to a single plugin directory or a repo marketplace root | `.` |
| `mode` | Execution mode: `scan`, `lint`, `verify`, or `submit` | `scan` |
| `format` | Output format: `text`, `json`, `markdown`, `sarif` | `text` |
| `output` | Write report to this file path | `""` |
| `profile` | Policy profile: `default`, `public-marketplace`, or `strict-security` | `default` |
| `config` | Optional path to a scanner config file such as `.plugin-scanner.toml` | `""` |
| `baseline` | Optional path to a baseline suppression file | `""` |
| `online` | Permit network access: live probing for `verify` mode and env-configured external analyzer credentials. When `false`, `MCP_SCANNER_API_KEY` and `MCP_SCANNER_LLM_API_KEY` are removed from the scan environment so they cannot enable external analyzers | `false` |
| `upload_sarif` | Upload the generated SARIF report to GitHub code scanning when `mode: scan` | `false` |
| `sarif_category` | SARIF category used during GitHub code scanning upload | `ai-plugin-scanner` |
| `write_step_summary` | Write a concise markdown summary to the GitHub Actions job summary | `true` |
| `publish_hint` | On public github.com repositories, add a link to the repository's HOL Plugins listing (claim it free, add a trust badge) to the concise job summary and the pull request comment. The job summary also links a free pre-flight of the scanned folder against the Claude, Codex and Cursor plugin directory submission rules. Makes no network request. | `true` |
| `report_to_hol` | Opt in to send the scan summary to HOL Plugins: score, grade, finding counts by severity, scanner version, commit, run ID and the scanned folder. No code, file contents or finding text. Listings built from the repository then show the latest result as checked in CI. Public github.com repositories only; the job needs `permissions: id-token: write`, because HOL checks GitHub's OIDC token for the repository, commit and run. A failed report is logged and never fails the job. | `false` |
| `registry_payload_output` | Write a machine-readable plugin ecosystem payload JSON file for registry or awesome-list automation | `""` |
| `min_score` | Fail if score is below this threshold (0-100) | `0` |
| `fail_on_severity` | Fail on findings at or above this severity: `none`, `critical`, `high`, `medium`, `low`, `info` | `none` |
| `cisco_skill_scan` | Cisco skill-scanner mode: `auto`, `on`, `off` | `auto` |
| `cisco_policy` | Cisco policy preset: `permissive`, `balanced`, `strict` | `balanced` |
| `install_cisco` | Install the opt-in Cisco skill-scanner dependency used by this repo | `false` |
| `install_source` | Package install source: `pypi` for the reviewed release path, or `local` for source-repo dogfooding | `pypi` |
| `submission_enabled` | Open submission issues for awesome-list and registry automation when the plugin clears the submission threshold | `false` |
| `submission_score_threshold` | Minimum score required before a submission issue is created | `80` |
| `submission_repos` | Comma-separated GitHub repositories that should receive the submission issue | `hashgraph-online/awesome-codex-plugins` |
| `submission_token` | Required when `submission_enabled` is `true`; use a token with `issues:write` access to the submission repositories | `""` |
| `submission_labels` | Comma-separated labels to apply when creating submission issues | `plugin-submission` |
| `submission_category` | Listing category included in the submission issue body | `Community Plugins` |
| `submission_plugin_name` | Override the plugin name used in the submission issue | `""` |
| `submission_plugin_url` | Override the plugin repository URL used in the submission issue | `""` |
| `submission_plugin_description` | Override the plugin description used in the submission issue | `""` |
| `submission_author` | Override the plugin author used in the submission issue | `""` |
| `pr_comment` | PR comment mode: `auto`, `always`, or `off` | `auto` |
| `pr_comment_style` | Both styles show the first finding, locations and score breakdown. `detailed` adds rule IDs and fixes to the findings table. | `concise` |
| `pr_comment_max_findings` | Maximum findings in the scan comment (up to 20) | `5` |

## Outputs

| Output | Description |
|--------|-------------|
| `score` | Numeric score (0-100) |
| `grade` | Letter grade (A-F) |
| `grade_label` | Human-readable grade label |
| `policy_pass` | `true` when the selected policy profile passed |
| `verify_pass` | `true` when runtime verification passed |
| `max_severity` | Highest finding severity, or `none` |
| `findings_total` | Total number of findings across all severities |
| `report_path` | Path to the rendered report file, if `output` was set |
| `registry_payload_path` | Path to the machine-readable plugin ecosystem payload file, if requested |
| `submission_eligible` | `true` when the plugin met the submission threshold and passed the configured severity gate |
| `submission_performed` | `true` when a submission issue was created or an existing one was reused |
| `submission_issue_urls` | Comma-separated submission issue URLs |
| `submission_issue_numbers` | Comma-separated submission issue numbers |
| `action_exit_code` | Action execution exit code |
| `pr_comment_status` | PR comment status (`created`, `updated`, `unchanged`, `skipped`, `disabled`) |
| `pr_comment_id` | PR comment ID when available |
| `pr_comment_url` | PR comment URL when available |

The action also writes a concise summary to `GITHUB_STEP_SUMMARY` by default. The full report is written to the job log for `text` output, or to the file you pass through `output` for `json`, `markdown`, or `sarif`.

When the scanned package declares a runtime-bearing surface, `scan` text, Markdown, and JSON reports and job summaries for `scan`, `lint`, and `submit` modes add a report-only **Guard coverage context** section. Lint text and JSON reports and all `verify` outputs omit it. The section links the relevant harness claim and local installation guide. This context is derived from the repository's checked-in coverage contract and does not probe a host, install Guard, or make a network request. It is omitted when no mapped runtime surface is detected. The [coverage context contract](https://github.com/hashgraph-online/hol-guard/blob/main/docs/guard/scanner-coverage-bridge.md) documents the JSON shape.

Mode notes:

- `scan` and `lint` respect `profile`, `config`, and `baseline`.
- `verify` respects `online` and writes a human-readable report for `format: text`.
- `submit` writes the plugin-quality artifact to `output` when provided, otherwise `plugin-quality.json`. `registry_payload_output` remains dedicated to the separate HOL registry payload.
- During installation with `install_source: pypi`, `scan`, `lint`, `submit`, and `verify` download the matching native runtime from GitHub Releases if it is missing. The Action verifies the download against the pinned wheel's manifest; a verified native helper is required for the native-only scanner. Offline installation needs a verified native runtime already present. This request downloads software; it does not send repository content. It is independent of `online` and `report_to_hol`, and is skipped when `PIP_NO_INDEX` or `UV_OFFLINE` is enabled. Local source installs use an existing verified matching runtime or compile one from the source checkout. Verification also provisions the matching native runtime.
- With `online: false` (the default), env-configured external analyzer credentials are removed from the scan environment, so runner- or organization-level `MCP_SCANNER_API_KEY` / `MCP_SCANNER_LLM_API_KEY` secrets cannot send repository content to external analyzers. Opt-in CI reporting, submission, and SARIF upload are separate from installation and use their own settings.
- `pr_comment_status` currently defaults to `skipped` in this Marketplace wrapper path.
- The action does not read a token on its own, so it posts no PR comment by default. To enable the comment, pass the workflow token through the step's `env` and grant `pull-requests: write`:

  ```yaml
  permissions:
    contents: read
    pull-requests: write
  steps:
    - uses: hashgraph-online/ai-plugin-scanner-action@v1
      env:
        GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
  ```

## Scanner to release evidence

Use the [Scanner to release evidence starter](../docs/guard/scanner-to-release-starter.md)
to connect a published release to the existing HOL Plugin Release attestation
contract. The starter keeps registration disabled until the repository owner
reviews the matching listing, OIDC binding, visibility, retention, and retry
behavior.

## Examples

### Basic scan with minimum score gate

```yaml
- uses: hashgraph-online/ai-plugin-scanner-action@v1
  with:
    plugin_dir: "."
    min_score: 70
```

### SARIF output for GitHub Code Scanning

```yaml
permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: hashgraph-online/ai-plugin-scanner-action@v1
        with:
          plugin_dir: "."
          mode: scan
          format: sarif
          fail_on_severity: high
          upload_sarif: true
```

This `plugin_dir: "."` pattern is correct for both single-plugin repositories and multi-plugin marketplace repositories. When `.agents/plugins/marketplace.json` exists, the action switches into repository mode and scans each local plugin entry declared under `./plugins/...`.

### With Cisco skill scanning

```yaml
- uses: hashgraph-online/ai-plugin-scanner-action@v1
  with:
    plugin_dir: "."
    cisco_skill_scan: on
    cisco_policy: strict
    install_cisco: true
```

### Dogfood the source-repo action bundle

Use this only inside `hashgraph-online/hol-guard`, where the action can install the adjacent source tree directly.

```yaml
- uses: ./action
  with:
    plugin_dir: "."
    install_source: local
```

### Export registry payload for ecosystem automation

```yaml
- uses: hashgraph-online/ai-plugin-scanner-action@v1
  id: scan
  with:
    plugin_dir: "."
    format: sarif
    upload_sarif: true
    registry_payload_output: ai-plugin-registry-payload.json

- name: Show trust signals
  run: |
    echo "Score: ${{ steps.scan.outputs.score }}"
    echo "Grade: ${{ steps.scan.outputs.grade_label }}"
    echo "Max severity: ${{ steps.scan.outputs.max_severity }}"
```

The registry payload mirrors the submission metadata used by HOL ecosystem automation, so the same scan can feed trust scoring, registry ingestion, badges, or awesome-list processing without reparsing the terminal output.

Treat submission fields as public. Use a short display name and a single line
of plain text for the description. The scanner skips structured values, local
paths and recognizable credential patterns. Check the exported JSON before
publishing, since free text can still contain private information.

Use a public HTTPS repository link without credentials, query parameters,
fragments or encoded paths. If the supplied link fails validation, the payload
keeps the score and leaves `pluginUrl` empty. Set `submission_plugin_url` to
the public link before opening an issue. The scanner never substitutes a
different destination for a rejected link.

### Score 80+ and auto-file an awesome-list submission issue

When the scan reaches `80+` and does not trip the configured severity gate, the action opens or reuses a submission issue in `hashgraph-online/awesome-codex-plugins`. The issue body includes a machine-readable registry payload so downstream registry automation can ingest the same submission event.

```yaml
permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Scan plugin and submit if eligible
        id: scan
        uses: hashgraph-online/ai-plugin-scanner-action@v1
        with:
          plugin_dir: "."
          min_score: 80
          fail_on_severity: high
          submission_enabled: true
          submission_score_threshold: 80
          submission_token: ${{ secrets.AWESOME_CODEX_PLUGINS_TOKEN }}

      - name: Show submission issue
        if: steps.scan.outputs.submission_performed == 'true'
        run: echo "${{ steps.scan.outputs.submission_issue_urls }}"
```

Use a fine-grained token with `issues:write` on `hashgraph-online/awesome-codex-plugins`. `submission_token` is required when `submission_enabled: true`. The action deduplicates by an exact hidden plugin URL marker in the issue body, so repeated pushes reuse the open submission issue instead of opening duplicates.

### Markdown report as PR comment

```yaml
- uses: hashgraph-online/ai-plugin-scanner-action@v1
  id: scan
  with:
    plugin_dir: "."
    format: markdown
    output: scan-report.md

- name: Comment PR
  uses: actions/github-script@v7
  with:
    script: |
      const fs = require('fs');
      const report = fs.readFileSync('scan-report.md', 'utf8');
      github.rest.issues.createComment({
        issue_number: context.issue.number,
        owner: context.repo.owner,
        repo: context.repo.repo,
        body: report
      });
```

## Release Management

- Publish immutable releases for this Marketplace wrapper repository automatically from the source scanner repo when `action/` changes merge to `main`.
- Move the floating major tag `v1` to the latest compatible release; version tags (`v1.x.y`) are created once per release and never re-pointed.
- Rewrite the primary `uses:` example in the published README from the floating `@v1` form to the immutable `@v1.x.y` release tag when a bundle change is committed, so published examples never teach consumers to depend on a mutable ref; reruns without source changes are detected in canonical form and publish nothing.
- Keep the canonical action in its own public repository for GitHub Marketplace publication.
- Configure `ACTION_REPO_TOKEN` as a secret in the source repository so `publish-action-repo.yml` can automatically sync the canonical action repository, refresh the `awesome-codex-plugins` submission guide, create releases, and publish autogenerated release notes.
- Configure `AWESOME_CODEX_PLUGINS_TOKEN` as a secret with `contents:write` and `pull-requests:write` access to `hashgraph-online/awesome-codex-plugins` so the same publish workflow can update the submission guide after each reviewed scanner release.
- Sync the install metadata and hash-locked runtime requirement files with the action bundle so the published action and the `awesome-codex-plugins` submission guide both point at the same reviewed scanner release and dependency closure.

## Source of Truth

The source bundle for this action lives in the main scanner repository under `action/`. Release artifacts from that repository should export a root-ready action bundle for the dedicated action repositories, and the publish workflow should refresh the `awesome-codex-plugins` submission guide from the same release metadata.

Direct edits in published action repositories should stay limited to Marketplace-specific copy or metadata. Functional changes and release publication logic belong in `hashgraph-online/ai-plugin-scanner` so merges there can publish matching action releases automatically.

## License

[Apache-2.0](https://github.com/hashgraph-online/hol-guard/blob/main/LICENSE)

## Mode-based workflow

Set `mode` to one of `scan`, `lint`, `verify`, or `submit`.

```yaml
- uses: hashgraph-online/ai-plugin-scanner-action@v1
  with:
    mode: verify
    plugin_dir: "."
```

For `submit` mode, point `plugin_dir` at one concrete plugin directory. Repository-mode discovery is supported for `scan`, `lint`, and `verify`, but `submit` intentionally remains single-plugin.

For `scan` mode, set `upload_sarif: true` to emit and upload SARIF automatically instead of wiring a separate upload step by hand.

## Container Distribution

The scanner is also published as an OCI image for container-first environments:

```bash
docker run --rm \
  -v "$PWD:/workspace" \
  ghcr.io/hashgraph-online/hol-guard:<version> \
  scan /workspace --format text
```

The image installs the scanner from the reviewed source tree at release build time. It is separate from the Marketplace action so teams that prefer `docker://` or explicit `docker run` flows can use a pinned image without changing the secure default action path.
