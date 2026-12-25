# Guard Release Checklist

Before each Guard harness release:

- Run the automated CI suite for the release branch.
- Confirm the privileged-workflow policy passes and every write/OIDC/package job uses full action commit SHAs.
- Confirm `uv` is exactly the reviewed release version and the release toolchain CycloneDX SBOM records its SHA-256.
- Update smoke evidence from `tests/fixtures/smoke-evidence-template.json` with current manual results.
- Confirm browser-assisted Guard Cloud connect flows still open the hosted OAuth connect page and can reach the local daemon.
- Confirm a fresh or upgraded installation reports Guard Cloud commands disabled until a local capability is issued.
- Confirm command capability issuance, expiry, tamper detection, one-job local approval, replay rejection, and revocation in an isolated instance; verify read-only Cloud sync remains available after command revocation.
- In release notes, call out that `hol-guard connect` is the canonical Guard Cloud sign-in flow and `hol-guard connect --headless` is the canonical SSH/CI flow.
- In release notes, call out that pasted `--token` login and legacy bearer setup are retired.
- Attach smoke evidence to the release notes or pull request before publishing.
- Verify trust attestation consumers support the v3 domain-separated subject bindings, key revocation, and replay policy described in `trust-attestation-security.md`.
- For Grok releases, complete the trusted executable checks in `docs/guard/grok-executable-security.md`, including
  workspace PATH collision, explicit custom registration, executable replacement, and sanitized-environment coverage.
- Verify known read-only `gh` commands remain prompt-free and remote mutations still require approval when piped
  through output formatters; see [GitHub CLI Capability Boundary](github-command-capability-security.md).
- Exercise device-key and observer-credential rotation/revocation using [the Protection Credential Rotation and Revocation Runbook](protection-credential-rotation-runbook.md), and attach the redacted acceptance record.
- Walk the confirmed deletion, false-positive/expected-offline, authorized-removal, transfer, and retirement cases in [the Protection Incident Response Runbook](protection-incident-response-runbook.md).
- Run the browser protection lanes described in [Browser protection gate](#browser-protection-gate).

For GitHub Action pin updates, keep Dependabot updates as individual pull requests. Review the upstream changelog
between the old and new commits, verify permission and runtime changes, retain the full commit SHA, and require the
configured CODEOWNER review before merging. If `astral-sh/setup-uv` changes, update its exact `uv-version` only after
reviewing both releases; the privileged-workflow policy rejects a floating or missing version.

When running Guard scans against untrusted content in a container, keep the runtime sandboxed:

- mount the target workspace read-only when possible
- disable outbound network access with `--network=none`
- drop ambient privileges with `--cap-drop=ALL` and `--security-opt=no-new-privileges`
- set explicit `--memory`, `--cpus`, and `--pids-limit` caps
- use a writable `tmpfs` only for the minimal paths the scan needs, such as `/tmp`

## Browser protection gate

Core qualification drives only the Oh My Pi core lane, so it never reaches the browser cases. For
every release candidate:

1. Build the exact-source wheels for the release head. Do not use an older wheel or an editable
   install.
2. Run the `browser` and `approval-retry` Gauntlet profiles on Claude Code, Codex and Cursor:

   ```sh
   python -m ci.gauntlet run --profile browser --harness claude-code \
     --timeout 900 --expected-source-sha <release-head-sha> \
     --output /absolute/path/outside-the-checkout/browser-claude
   python -m ci.gauntlet run --profile approval-retry --harness claude-code \
     --timeout 900 --expected-source-sha <release-head-sha> \
     --output /absolute/path/outside-the-checkout/approval-retry-claude
   ```

   Repeat both with `--harness codex` and `--harness cursor`, each into its own output directory.
3. Read every lane's `summary.json`, and the `false-positives.json` of each discover-mode full-task
   lane, with the rows ranked by `policy_action`: blocks first, then reviews, then the rest.
4. Put the browser budget table from `summary.json` in the release report: false pauses, approvals
   over budget, repeat prompts, provider-added prompts, review rows missing a choice and failed
   protection cases. A budget that reads `unmeasured` is not a pass.
5. List the lanes that ran and the lanes that did not, with the reason for each lane that did not.
6. A browser false-positive class that is new since the previous tag is fixed before the release,
   with its gate row and live case, never waived in the report.
7. Run the mining tool (`scripts/mine_browser_prompts.py`) on a copy of a Guard database, never the
   live file, and add every new candidate class to `docs/guard/browser-false-positive-ledger.json`
   with its reason code, driver, fix pull request, gate row id and live case id, or a `by_design`
   sentence when the review stays on purpose. Rebuild each class with synthetic names.
   `python -m scripts.browser_fp_ledger --check` fails on a gate row, live case or driver that does
   not exist. `python -m scripts.browser_fp_ledger` prints the table for the tracking issue; a class
   without all three ids is open, and an open class older than the previous tag goes in the release
   report as a known defect. Do the same after each new reference driver.

## Release channels

Guard uses two isolated release lines:

- `main` is the stable 3.x source. Merge the Dispat pull request, or dispatch `Publish to PyPI` as a break-glass path, to publish from `main`.
- `release/3.0` remains the long-lived 3.x alpha release branch. It receives compatible `main` fixes by regular forward merges, never by backporting unfinished alpha-only behavior into `main`.
- PyPI 3.x alpha versions use public PEP 440 versions such as `3.0.0a1`. Package installers ignore these prereleases unless users opt in with an exact version or an explicit prerelease flag.
- TestPyPI receives only Guard. Production alpha publishing also stages `plugin-scanner` at the matching prerelease version and checks each project separately.

### Publish a stable 3.x release from main

1. Land the intended changes on `main` with conventional commits (`feat` for minor, `fix` for patch, `feat!` or `BREAKING CHANGE` for major).
2. The `Dispat` workflow opens or updates a `chore(release): <version>` pull request with changelog and version metadata.
3. Merge that pull request when the batch is ready. Merging it tags the release commit and dispatches `Publish to PyPI` for `release_channel=stable` and `release_train=main`.
4. Confirm the dispatched publish builds native wheels, uploads to PyPI, and creates the GitHub release assets.
5. Maintainers can still dispatch `Publish to PyPI` from `main`, or from the existing `v<version>` tag if `main` has moved, with the exact version and `expected_sha`.

Normal pushes to `main` still build and verify packages without publishing.

### Dispat package inventory and release checks

The [Dispat configuration](../../dispat.yaml) names one repository and one fixed
version group, `products`. All four packages share the stable tag `vX.Y.Z`.

| Dispat package | Distribution | Release inputs |
| --- | --- | --- |
| `guard` | `hol-guard` | Root `pyproject.toml`, Python version module and editable `uv.lock` entry. Includes the native runtime and dashboard. |
| `scanner` | `plugin-scanner` | Thin console scripts and metadata generated from the same project. Its dependency and optional extras pin the exact Guard version. |
| `desktop-macos-arm64` | macOS Desktop Core | Signed and notarized executable and onedir archive, each with a manifest and attestation marker. |
| `desktop-linux-x64` | Linux Desktop Core | GNU x64 executable, update manifest and attestation marker. |

Guard supplies the version and runtime for the other three packages. Rust crates and
the private dashboard build with Guard. Container images, MCPB and registry metadata
follow the release they package.

With Dispat `1.11.0-rc.19`, Python 3.12 and `packaging` in a full checkout, run
`python -m scripts.ci.dispat_plan` to preview the stable proposal without writing files.
The planner reads commits since the latest reachable stable tag and translates
subsystem scopes into group-wide conventional changes in a temporary repository.
It runs `dispat status --strict --require-release --group products` and requires
all four packages to agree. Running status directly in the checkout can omit subsystem scopes.

The [Dispat workflow](../../.github/workflows/dispat.yml) updates `dispat--main`.
A manual commit pauses automatic updates. Automatic updates are signed and fast-forward only.
Before merging, reconcile those changes with the current plan. The workflow rechecks
the first parent of the merge and all version files, then creates the tag at the
reviewed SHA. A retry accepts the same tag and SHA and refuses to move the tag.
Retire any previous release proposal and update branch rules tied to the old workflow
when enabling this workflow.

Use the reviewed workflow for publication. In rc.19, fixed versioning coordinates
the plan but each package records publication separately. With release commits
enabled, two packages sharing a tag can collide on a receipt (`E224`) or on
different commits (`E335`). Even with a common HEAD, a partial publish can leave
the tag visible for both packages. Direct `dispat release` is disabled here.

#### Reconcile a manual stable release

A break-glass dispatch can publish a newer version while leaving the source
version on `main` unchanged. Automatic planning stops on this mismatch.

1. Confirm the stable publication completed. Repair any incomplete release first.
   Start a clean branch from current `main` with full history and up-to-date tags.
   Use an ordinary branch name distinct from `dispat--main`.
2. With the GitHub CLI available, run `python -m scripts.ci.dispat_plan --reconcile`.
   It checks the newest reachable stable tag, the version in the tagged source,
   and the successful publication status for that version and commit. It writes
   only the three version files and changelog in your checkout.
3. If the command reports that Unreleased notes changed, compare them with
   `git show vX.Y.Z:CHANGELOG.md` for the confirmed publication. Move only the
   shipped notes to the new section and leave later changes under Unreleased.
   Run `python scripts/sync_repo_version.py --version X.Y.Z` for that same version.
4. Preview with `python -m scripts.ci.dispat_plan` and review the metadata in a
   `chore` pull request. Merging resumes planning from the published tag.
   Leave the tag intact and do not dispatch another publication for that version.

#### Test and publish stages

The [package test workflow](../../.github/workflows/dispat-tests.yml) runs one
`dispat run test` job per selected package in parallel. The main release requires
all four jobs before packaging or native precompilation. Each desktop workflow
requires Guard and its own platform tests before building. All Dispat checkouts
need full Git history, even with `--since all`.
For stable repairs the workflow resolves the tag once before the matrix starts.
Every package tests that commit. The build rechecks the resolved source and
checkout against the tested commit, stopping if the tag changed in between.
Repairs of tags predating Dispat use the same focused suites as older PR alphas.

Before publication, the assembly job runs native artifact validation and Twine
metadata checks in parallel. Both must pass. Each upload job selects a single
`publish` script through `dispat run` with the authorized version and verified files.
The release workflow still controls approvals, tag reservations, quotas, immutable
repair inputs and post-upload checks. Use that workflow for retries.

- The PyPI jobs use the workflow revision for publishing code, or the base
  revision for PR canaries. A canary targeting a pre-Dispat base uses the
  previous pinned TestPyPI action. Dispat jobs sign with the locked `release-signing` group
  and use `uv publish` with trusted publishing and PEP 740 attestations.
  Guard runs first. The stable scanner upload waits when Guard is deferred.
- Each desktop feed keeps its own runner, queue and signing policy. After the
  registry check, its package verifies the tag, source commit, target and hashes
  again before adding the declared assets to the existing release. The feed
  downloads the published files and verifies provenance.

#### Reproduce the input checks

To reproduce the release input checks, use a disposable checkout. Preparation
writes generated files there. With the release toolchains installed, run

```sh
uv sync --frozen --extra dev --extra publish --extra cisco
PATH="$PWD/.venv/bin:$PATH" dispat run test --since all --group products --env-file /dev/null
python scripts/refresh_extension_artifacts.py --trust-only
cargo +1.89.0 build --manifest-path rust/Cargo.toml --locked --release \
  -p guard-command --bin guard-command-source -p hol-guard-runtime --bin hol-guard-runtime
VERSION=$(uv run --no-sync python scripts/sync_repo_version.py --check)
STAGING_DIR=$(mktemp -d)
export VERSION STAGING_DIR
dispat run prepare --since all --group products --config dispat.yaml --env-file /dev/null
```

`--since all` prepares both Python distributions even on a tagged commit. Inspect
`$STAGING_DIR/plugin-scanner` and `$STAGING_DIR/directory/summary.json`.
The build regenerates and checks the Markdown directory and extension count.
It stages both legacy catalogs when they fit the size limits, or the verified
unavailability marker when they exceed them. The existing extension delivery
workflow publishes the signed paged directory. Keep generated catalogs out of PRs.

### Publish a 3.x alpha

1. Merge the intended changes and the latest compatible `main` fixes into `release/3.0`.
2. Wait for the standard Linux and cross-platform CI jobs on the branch to pass.
3. A push to `release/3.0` automatically computes the next unused `3.0.0aN` version from PyPI, TestPyPI, and existing alpha tags, reserves `alpha/v<VERSION>` against the exact branch commit, and publishes the verified artifact to both registries.
4. For an explicitly authorized replay or fixed version, run the `Publish to PyPI` workflow from `release/3.0` with `release_channel=alpha`, `release_train=3.0`, a new `release_version` such as `3.0.0a1`, and `expected_sha` set to the authorized branch commit.
5. Confirm the workflow's Linux suite, Windows suite, package checks, and PyPI trusted publish all pass.
6. Verify the generated `alpha/v<VERSION>` GitHub prerelease and install the exact version in a clean environment.
7. Record compatibility findings against the alpha without changing the default stable installer path.

The workflow rejects alpha versions outside the 3.x line, rejects non-alpha prerelease types, rejects alpha publishes from any other branch, binds every tag and artifact to the exact branch commit, and prevents alpha artifacts from entering the stable repository-version synchronization flow.

### Desktop Core alpha sidecars

The `Desktop Core macOS feed` workflow can publish signed, notarized macOS Core sidecars to an existing `alpha/v<VERSION>` prerelease. Alpha runs happen only by explicit dispatch; scheduled and push runs stay stable-only and never look for alpha releases.

Dispatch from `main` with an exact version, the alpha publish run, and the alpha source commit:

```sh
gh workflow run desktop-core-alpha-feed.yml --ref main \
  -f core_version=<VERSION> -f release_channel=alpha \
  -f publication_run_id=<RUN_ID> -f publication_source_sha=<ALPHA_SOURCE_SHA>
```

- `core_version` must match `3.<minor>.<patch>a<N>` exactly. `release_channel` defaults to `stable`, which keeps the existing behavior.
- The `alpha/v<VERSION>` release must be a published prerelease, not a draft, and its tag must point at `publication_source_sha`. The workflow never creates or edits releases.
- The publish run must be a `main` dispatch of `publish.yml` whose `Publish alpha to PyPI` job succeeded. The alpha source commit must be an ancestor of that run's commit, not necessarily the head of `main`.
- Manifests declare `"channel": "alpha"`. Existing complete sidecar assets are reused, so rerunning a dispatch is safe.
- If the prerelease or tag is deleted before upload, the run fails and nothing is recreated.
- Alpha dispatches queue separately from the stable feed. A `main` run in which only the alpha publish jobs succeeded does not trigger MCP registry or MCPB publishing.

### Cut an optional test alpha from main

Use this to try a large batch on real machines before the stable Dispat PR merges. A main alpha never changes the stable version line, the Dispat PR, or the default installer path.

1. Run the `Dispat` workflow from `main` with `workflow_dispatch`. Leave `alpha_version` as `next`, or name an exact unused `X.Y.0aN`. Only maintainers may start it.
2. The workflow dispatches `Publish to PyPI` with `release_channel=alpha`, `release_train=main`, and `expected_sha` set to the current `main` commit. `next` resolves to the next minor after the current stable version, for example `3.43.0a1` while `3.42.0` is current, then `3.43.0a2` for the next request.
3. The publish reserves `alpha/v<VERSION>`, uploads the verified artifact to PyPI, creates the `alpha/v<VERSION>` GitHub prerelease, and dispatches the Desktop Core feed with `release_channel=alpha` so the signed sidecars land on that prerelease.
4. Main may keep moving during the publish; the source commit only has to remain part of `main`'s history.

Once `X.Y.0` ships as stable, later `next` requests move to `X.(Y+1).0a1`.

To test the alpha:

- CLI: `hol-guard update --alpha`, or install the exact version with `uv tool install 'hol-guard==<VERSION>'`.
- Desktop: select the Alpha update channel. Desktop offers only alpha Core builds that still have a live `alpha/v<VERSION>` prerelease with signed sidecars.

### Cut an alpha from a pull request

A repository admin can publish the current head of any pull request as a main-train alpha without merging it. Run `Publish to PyPI` from `main`, so the workflow file on `main` is what runs:

```sh
gh workflow run "Publish to PyPI" --repo hashgraph-online/hol-guard --ref main \
  -f release_channel=alpha \
  -f release_train=main \
  -f release_version=next \
  -f expected_sha=<pull-request-head-sha> \
  -f pull_request=<number>
```

- `expected_sha` must be that pull request's head at dispatch, including a head that lives in a fork. The workflow builds that commit and publishes the next `X.Y.0aN`.
- If the approved commit predates `dispat.yaml`, all four package jobs run focused tests directly from that checkout and the build uses its original preparation scripts. Removing an existing configuration fails the gate.
- A person who is not a repository admin can start the workflow, and the admin check stops it before it builds. The GitHub Actions bot cannot use this input. Any repository admin can publish; the two-maintainer allowlist applies only to an ordinary main alpha.
- Release scripts in the publish jobs come from `main`. The pull request is the source that gets compiled. That build does not write the main release caches, and it does not publish a container image.
- Leave `pull_request` empty for a normal main or `release/3.0` alpha. This path does not change those dispatches.
- PyPI and the `alpha/v<VERSION>` prerelease are published. Desktop Core sidecars are not, because those feeds only accept a commit that is already on `main`.
- Install it with `uv tool install 'hol-guard==<VERSION>'` or `hol-guard update --alpha`.
- The Delete alpha release workflow only removes an alpha whose commit is still on `main`. Remove a pull request alpha with `gh release delete` below.

### Delete a test alpha

Run the `Delete alpha release` workflow with the alpha `version`. It deletes the `alpha/v<VERSION>` prerelease, its tag, the Desktop Core sidecars attached to it, and the matching container image. Guard and Desktop alpha updates stop offering that version immediately.

The same cleanup by hand:

```bash
gh release delete alpha/v<VERSION> --repo hashgraph-online/hol-guard --cleanup-tag --yes
```

PyPI never allows a published version to be deleted or reused. The PyPI files stay, but installers skip prereleases unless asked for one. To hide the version from exact pins too, yank it on the PyPI release management page. The next `next` request skips deleted numbers and uses a fresh `aN`.

### Continue alpha maintenance

1. Land compatible fixes on `main` and publish them through the stable Dispat path.
2. Forward-merge compatible `main` fixes into `release/3.0`.
3. Let both branch CI matrices pass before the next alpha.
