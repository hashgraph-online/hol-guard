# Guard Architecture

Guard lives inside `codex_plugin_scanner` and is the local product surface for harness protection. The existing scan engine remains the trust and evidence core, but the user workflow starts with local harness installs and launch interception rather than CI.

The runtime is split into:

- `guard/harness`: the registry and the generic client that carries each harness's discovery, install and hook calls to the native runtime
- `guard/shims`: local launcher shims that route harness launches through Guard
- `guard/consumer`: orchestration for detection, policy evaluation, and consumer-mode scan output
- `guard/policy`: local action resolution for allow, review, warn, and block decisions
- `guard/receipts`: receipt creation for first use and changed-artifact events
- `guard/runtime`: wrapper-mode launch flow and optional sync endpoint integration
- `guard/store`: SQLite persistence for snapshots, diffs, receipts, managed installs, and sync state
- `guard/schemas`: stable JSON payloads for consumer-mode outputs

Runtime detectors include a Safe Decode scanning layer for encoded commands and prompt text. It unwraps bounded base64, hex, gzip, heredoc, Python `-c`, Node `-e`, and PowerShell `-EncodedCommand` layers, redacts decoded previews, records the detector version in evidence, and never executes decoded payloads.

Guard evaluates local artifacts in this order:

1. Discover harness config and managed artifacts
2. Normalize each artifact into a stable snapshot
3. Compare against the last stored snapshot
4. Resolve the effective policy action
5. Record a receipt and optional diff
6. Launch the harness only if the effective action is not `block`

### Reading local install scans

The optional `scanner_context` field in `guard-consumer.v2` describes the local
scan that informed the install recommendation. Older clients and runtimes may
omit it. In `guard.local-scan-context.v1`, `declared` lists the capability
labels that pass the scanner's public snapshot filter. An empty list cannot
prove the integration has no capabilities. A declaration does not establish
that a tool ran or that Guard approved it.

The `local-install` profile reports the highest finding severity and the
selected Cisco policy. Check the integration status separately to see which
analyzers ran. Static evidence expires 30 days after collection. A future or
unreadable collection time yields unknown freshness. Recheck `expires_at`
before displaying a saved result.

By default the source binding is `local-only`. The revision and package digest
stay null because the local snapshot hash includes the path and score.

To check a specific commit on POSIX, start in a trusted, clean checkout.
Keep the commit object outside the directory being scanned.

```sh
revision=$(git rev-parse --verify HEAD) &&
object=$(mktemp) &&
git cat-file commit "$revision" > "$object" &&
hol-guard scan . --source-revision "$revision" --commit-object "$object"
```

The scanner verifies the full Git tree against the supplied revision and scans
a private copy. Only the top-level `.git` is skipped. Extra files, including
ignored files, can prevent verification. Use at most 2,048 regular UTF-8 files
with ASCII paths and a 4 MiB total budget including paths. Executable files,
links and deep scans are unsupported in this mode.

`git-snapshot` identifies the checked source. Its package digest covers the
measured files. It does not establish publisher identity, release freshness
or what was installed. Neither binding authorizes calls or proves a remote run.

The local product loop is:

1. `hol-guard start` detects supported harnesses and suggests the next step
2. `hol-guard install <harness>` creates a local launcher shim
3. `hol-guard update` upgrades the installed Guard CLI in the current environment
4. `hol-guard run <harness>` evaluates changes before the harness launches
5. `hol-guard receipts` and `hol-guard status` let users inspect local decisions
6. `hol-guard connect` stays optional, with `hol-guard login` preserved only as a redirecting compatibility alias

Wrapper mode is still the core execution strategy in this phase. Config mutation is limited to documented local hook helpers, where Guard can add and remove its own hook entries in workspace-local Claude settings or workspace-local Copilot CLI repo hooks.

For Microsoft Copilot, Guard supports two real local boundaries only:

1. the `copilot` CLI wrapper and repo-local `.github/hooks/*.json` hook surface
2. MCP artifact detection from `~/.copilot/mcp-config.json` and workspace `.vscode/mcp.json`

That does not extend to VS Code Copilot extension-host interception.

Cisco AIBOM stays out of Guard runtime policy in this phase. If it returns later, it should attach to evidence or export paths rather than launch blocking or approval flow.

## Command protection references

- [Command extension architecture](command-extension-architecture.md)
- [Command extension precedence](command-extension-precedence.md)
- [Command extension threat model](command-extension-threat-model.md)
- [Managed Controls threat model](managed-controls-threat-model.md)
- [Package command extension coverage](command-package-extension-coverage.md)
- [Infrastructure command extension coverage](command-domain-extension-coverage.md)
- [Cloud command extension coverage](command-cloud-extension-coverage.md)
- [Storage command extension coverage](command-storage-extension-coverage.md)
- [Backup command extension coverage](command-backup-extension-coverage.md)
- [Remote command extension coverage](command-remote-extension-coverage.md)
- [Database command extension coverage](command-database-extension-coverage.md)
- [Framework command extension coverage](command-framework-extension-coverage.md)
- [Search and messaging command extension coverage](command-search-messaging-extension-coverage.md)
