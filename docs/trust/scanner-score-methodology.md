# How to read the scanner's security score

Run `plugin-scanner scan . --format json` and find `universal.decision` in the result. Start with `safetyGate`, `freshness`, and `confidence`. Use `weightedScore` to compare runs with the same `scoreVersion` and comparable evidence. The report lists check coverage under `universal.coverage` and records when each piece of evidence expires under `universal.evidence`.

## Reading evidence for one score

Match each key in `universal.decision.scoreDimensions` to `universal.dimensionEvidence`. Look up its
`evidenceHash` in `universal.evidence` to see the producer and checks. Compare `expiresAt` with the
current time before relying on the result. Local discovery can expire before static checks do.

- `complete` means the scanner collected the inputs for that dimension. A completed check can still fail.
  Confidence cannot exceed the overall decision and falls to low when freshness is stale or unknown.
- `partial` means limited support with low confidence. Examples include incomplete discovery, missing
  analyzers and a supplied package digest without independent release proof.
- `missing` has unknown confidence and no hash or dates. An HTTP response alone leaves local runtime
  behavior missing. A zero for maintenance means the scanner lacks verified history.

Older reports may omit the index. Treat the support for each dimension as unknown in that case.

## When a tool inventory is missing

Run discovery again after the server finishes updating. A list change during discovery, even before the first reply,
can mix two versions of the same catalog. Guard withholds the affected list and its comparison
until a scan gets a consistent result. A missing comparison does not mean a tool was removed.

Check the full set of pages from each server. Give each tool and prompt a unique name,
each resource and skill a unique URI, and each argument within a prompt a unique name.
Use JSON booleans for tool hints. Hints describe what the server claims and never authorize a call.

For MCP 2026-07-28 lists,
return `ttlMs` and `cacheScope` on every page. Use `0` for an immediately stale result
and `private` for user-specific data. Keep the same scope across pages. Session
servers (2025-11-25, 2025-06-18 and 2025-03-26) can omit both fields.
The scanner never reuses these responses across users. A local server can
negotiate an earlier session in its initialize reply. The trace records
the agreed version. March and June sessions skip task discovery.

### Task discovery and runtime credit

The scanner uses the version negotiated by the existing stdio probe. It never
downgrades a connection to look for tasks. With MCP 2026-07-28, the tasks
extension is a declaration. Even if a server also sends a `tasks.list`
capability, Guard sends no task requests and awards no points for the declaration.

With MCP 2025-11-25, a server advertising `tasks.list` commits to returning
valid metadata on every page. A partial list or a repeated task ID prevents
that scan from earning runtime credit. Check page cursors, timestamps and
durations before rescanning. Guard discards task IDs, status messages and
cursors. It never requests task results or changes task state.

During stdio session discovery, a server can cancel its own pending ping
before the scanner sends a reply. This does not cancel a scanner request
with the same ID. Guard skips ping replies for IDs longer than 128 characters
and keeps other valid replies in a March batch. Cancelled pings use no reply budget and earn no credit.
If the first process times out, exits with an error or receives a fatal
signal, the scanner records the failure and skips the session retry.

When comparing tool schemas, the scanner preserves numeric limits that
would otherwise round to the same value. For example, changing a minimum
from `0.5` to `0.50000000000000001` changes the tool inventory digest.
Adding a trailing zero to the latter leaves the digest unchanged. Compare
releases scanned with the same scanner version and complete coverage.

## Security score v4

The scanner multiplies each dimension's score by its weight and rounds the total. `scoreDimensions` includes the inputs and their evidence labels.

If no applicable static check finished, the report keeps the original score in
`rawSecurityScore` and awards zero security behavior points. It reports
`check_coverage_incomplete` and requires review unless already blocked. A successful
discovery receipt can still earn runtime points. Unfinished checks earn no points
toward package conformance.

Use `coverage.checkCoveragePercent` for the share of applicable checks with a recorded result and `coverage.analyzerGapCount` for missing analyzer evidence. `coverage.coveragePercent` is the share of available points earned. Compare reports with the same `coverage.coverageFingerprint` to match the scan profile, applicable checks and analyzer coverage.

| Input | Weight | What the scanner measures |
| --- | --- | --- |
| Security behavior | 30% | The effective scanner score from its checks and policy. |
| Package and protocol conformance | 20% | Points earned on applicable checks, as a percentage of available points. |
| Source and dependency provenance | 15% | 25 points each for a full source commit identifier, a supplied SHA-256 package digest, and a passing check for lockfiles or pinned requirements across the detected dependency manifests. The first two are assertions. The remaining 25 points require independently verified release provenance. |
| Runtime behavior | 15% | A recorded local stdio behavior receipt and an overall passing verification run. The dimension scores zero if the receipt is missing or any required verification check fails. An HTTP reachability receipt has its own evidence entry. |
| Maintenance reliability | 10% | The scanner reports zero and `no-maintenance-evidence` until it can verify maintenance history. Integration completion is recorded under check coverage. |
| Transparency | 10% | Whether the redacted report carries a source revision or package digest. |

Critical findings and a failed policy set the weighted score to zero and block the safety gate. A high-severity finding caps the weighted score at 69 if the gate has not already blocked the result. Check the finding list and reason codes to see what triggered the decision.

The verified scan tier requires fresh, complete checks, a passing local behavior receipt, a full source commit and SHA-256 digest, and at least 90 points in both static security and check conformance. The tier describes the observed scan. Confirm publisher ownership and release integrity separately. The weighted score still reflects missing provenance and maintenance evidence.

## Review dependency sources

A release can replace a registry version with a direct download and keep the same
dependency count. Compare `dependencySources` on the two static receipts. Each
declaration counts once per scope. A package listed for development and runtime
contributes twice. The scanner reads `package.json` and `pyproject.toml` offline.

| Field | What to check |
| --- | --- |
| `direct` | Review URL and source control references, including repository shorthand. Verify the commit or archive digest. |
| `local` | Confirm file, link and workspace references resolve inside the intended release. |
| `exact` | Check simple numeric npm versions and single Python equality pins against the lockfile. |
| `other` | Review ranges, tags and requirements outside the recognized forms. |

The scanner omits this field for incomplete graphs and when there are no supported
declarations. Equal totals can hide a package swap. Check the manifest diff for
specific changes. These counts describe declarations and carry no score credit.

## Why two scans can score 82 and need different actions

An analyzer can start successfully and still skip files. Check `coverage.analyzerGaps` when
`decision.reasonCodes` includes `analyzer_coverage_incomplete`. A `review` decision tells you to
inspect the gap and rerun the affected checks. It does not imply the skipped file is dangerous.

These synthetic examples use `security-score.v4`. To isolate the effect of each decision rule,
they hold the static score and point coverage at 100. The baseline has a source commit, package
digest and successful local discovery. It has no lockfile or maintenance evidence. Each row
changes one condition. The reported weighted score rounds to the nearest integer, with ties
going to the even integer.

| Change from baseline | Weighted score | Safety gate | Confidence | Tier |
| --- | ---: | --- | --- | --- |
| None | 82 | pass | high | verified |
| Analyzer skipped an input | 82 | review | medium | reviewed |
| Analyzer unavailable | 82 | review | medium | reviewed |
| Evidence expired | 82 | review | medium | reviewed |
| Static scan only, no behavior receipt | 68 | pass | medium | reviewed |
| High severity finding | 69 | review | high | reviewed |
| Critical finding | 0 | blocked | high | blocked |

Confidence describes the evidence. A scanner can have high confidence in a critical finding.
Use the safety gate and the reasons alongside the score.

## Check the evidence before relying on a result

- Match the source revision or package digest to the artifact you are reviewing. Keep the scanner version and score version with any saved report.
- Freshness measures the age of the evidence when the report is generated. Static evidence expires after 30 days, local behavior evidence after seven days, and remote evidence after one day. Check the relevant expiry dates against the current time when you read a saved report. A missing or unreadable expiry leaves that entry's age unverified. The report can still show fresh static evidence after a runtime check times out.
- For stricter freshness requirements, use `plugin-scanner scan ./plugin --format json --evidence-max-age-hours static=24`. Set each of `static`, `behavior`, and `remote` once, using whole hours between 1 and the default for that kind. The result records the shorter expiry for any evidence collected in the scan.
- Confidence describes how much the scanner could substantiate. Read the incomplete integration and analyzer gap counts before comparing a partial result with a complete scan.
- Use the score to prioritize review and compare like-for-like runs. Treat installation approval as a separate decision. Read [the scanner's test corpus and known gaps](scanner-evasion-corpus.md) for examples of behavior outside its static coverage.

## Ask for a score or finding review

Check that the report matches the public revision or package digest you meant to scan. If the finding or score still looks wrong, use the [False positive form](https://github.com/hashgraph-online/hol-guard/issues/new?template=false-positive.yml). Include the rule ID or score dimension, the scanner and score versions, and what you expected. Include the result hash if you have it so the reviewer can identify the report.

Share a public example or a redacted reproduction. Follow the [private reporting instructions](../../SECURITY.md#reporting-a-vulnerability) if the details would expose a vulnerability. After a correction, scan the same revision or package again and compare the affected finding or score dimension.

## Check the ZIP before a hosted plugin upload

Run `plugin-scanner verify-hosted-plugin ./plugin.zip --metadata ./request.json`.
Supply just the upload's `name` and `description` in the local JSON file.
Omit `--metadata` for a layout check alone. The report records whether both fields
were compared and the SHA-256 digest of the ZIP. Use that same ZIP for the upload.

The [Agents API upload format](https://developers.openai.com/api/docs/guides/agents-api/tools/plugins)
requires one top-level folder containing `.codex-plugin/plugin.json`. A root
`plugin.json` alone does not meet this requirement. The check reads the manifest
without extracting or uploading files. It skips desktop hook execution and does
not verify the contents of other members, grant permissions or change the score.

Exit 0 means the checked layout and any supplied metadata matched. Exit 1 reports
a packaging problem. Exit 2 means inspection was incomplete. Local limits are
4 MiB of ZIP data, 500 entries, 32 MiB of declared expanded data, 200-fold expansion
per member, and 256 KiB each for manifest and request. Use stored or deflated files.

## Verify a published release

Use the downloaded artifact and its GitHub build attestation bundle. Get the expected repository ID,
full commit SHA, tag, and build workflow independently of the bundle.

```bash
plugin-scanner verify-release ./example.mcpb --bundle ./release.intoto.jsonl \
  --repository example-org/example-server --repository-id "$REPOSITORY_ID" \
  --source-ref refs/tags/v1.2.0 --source-revision "$SOURCE_REVISION" \
  --workflow .github/workflows/release.yml --format json
```

The command requires GitHub CLI 2.102.0 or newer for
[exact workflow identity verification](https://github.com/cli/cli/security/advisories/GHSA-wjmr-j3rp-mh2g).
It may need network access to obtain trusted signing roots. A successful
check binds the artifact SHA-256 to the expected repository, commit, tag, and workflow. The JSON result
omits the bundle and local paths and follows the [release provenance schema](../guard/schemas/github-release-provenance.v1.schema.json).
Both `unverified` and `unavailable` exit with status 1. Read `status` and `reason` before deciding what to fix.
For `unverified`, check the expected release identity and attestation. For `unavailable`, check the input
files and verifier installation before retrying. Neither result establishes where the artifact came from.

A service that consumes this result must control the verifier and match the artifact digest and source
identity to the release it expected. A submitted JSON result can be fabricated, and the archive digest
is distinct from a scan's file-tree digest. Release verification is separate from the scan's score and
safety decisions.

### Compare two published builds

Add all four options below to the same command to check an earlier release.
The repository ID and workflow apply to both artifacts. Supply independent
pins for each tag and revision. This comparison makes online GitHub API
requests after both build attestations pass.

```text
--previous-artifact ./previous.mcpb --previous-bundle ./previous.intoto.jsonl \
  --previous-source-ref refs/tags/v1.1.0 --previous-source-revision "$PREVIOUS_REVISION"
```

Use stable three-part versions with an optional v prefix. The comparator
requires two distinct immutable releases. Each tag must resolve to its
pinned commit and each archive digest must match exactly one uploaded
asset. Choose the same asset name on both releases, or names that differ
only by a delimited release version. The later release must advance the
version, publication time and commit history. Its bytes must also change.

The JSON format for this mode is `guard.scanner-release-history.v1`.
On success, `history` contains both commit IDs, both archive digests,
publication times, commit distance, check time and expiry in Unix seconds.
Refresh the comparison after 24 hours. An unsupported pair returns
`unverified` and unavailable verification returns `unavailable`. Both omit
evidence by setting `history` to null and exit with status 1.

This proves ordering for the selected builds. It does not establish
that they were consecutive, that a finding was fixed or that the code
was tested. No maintenance points are awarded from publication alone.

### Compare static findings for the two releases

Add these four inputs to the two-build command on a POSIX host.
Preserve every regular file, its bytes and Git executable bit. Supply the raw commit
bodies from `git cat-file commit` for each pinned revision. Keep the
commit bodies outside both trees.

```text
--previous-source-tree ./earlier --previous-commit-object ./earlier.commit \
  --source-tree ./current --commit-object ./current.commit
```

After verifying the releases, the scanner reconstructs each Git tree,
checks the commit ID and scans a separate copy with execution disabled.
The reader supports up to 2,048 files and a 4 MiB encoded request.
Symlinks, submodules and changed files prevent verification. Binary files
contribute to source identity and the other changes group. This comparison
does not analyze their behavior.

To reproduce the source digest, sort by encoded path and hash each UTF-8
path, NUL, body and NUL with SHA-256. Ordinary text stays unchanged. Prefix
executable text paths with `:x:`. For files containing NUL or invalid UTF-8,
use lowercase hex for the body and prefix the path with `:b:` for regular
files or `:X:` for executables. Literal colons in paths are unsupported.
The downloaded archive has its own digest.

Check `history.sourceComparison.declarationChanges.changedGroups` even
when the finding counts match. For example, a new install script can
change the scripts group without triggering a rule. The comparison uses
package declarations, common script files, npm and Python manifest fields,
hook files and lockfiles. A lockfile edit alone does not prove a dependency
changed. Paths, values and per-group hashes stay local.

`none_detected` covers only these static inputs. Unsupported forms and
redacted values can hide changes. Skill frontmatter is checked by the scanner's
bounded parser, and its per-skill comparison currently measures tool declarations.
Recognized but unmeasured per-skill capabilities make the comparison unavailable.
If the comparison cannot run, the status is `unavailable`. Neither outcome
establishes runtime behavior or adds points.

Read `history.sourceComparison` for counts of new, retained and previously
observed findings, including the number of new high or critical findings.
The scanner compares rule, source, category, path and severity, counting
duplicates. A move or a severity change can make a finding appear new.
Investigate the two reports before describing a fix. An incomplete scan,
a package scope change or different checks return exit code 1 and no
comparison.

Only a verified pair produces a separate `history.sourceComparison.universal`
assessment under `security-score.v5`. A changed snapshot earns 25 of 100
maintenance points when it adds no findings, preserves or improves covered
points, passes the default policy and has no high or critical findings.
That contributes 2.5 points before rounding the weighted total. Otherwise
the comparison earns zero. The static security score stays unchanged.
This assessment expires within 24 hours. It cannot establish runtime
behavior or clear a review. Ordinary scans continue to use v4.

### Track scanner appeal outcomes

During triage, apply `scanner-appeal` to reports about the scanner CLI, GitHub Action, or a marketplace scanner result. Record the public revision or package digest and the disputed rule or score dimension where available. Apply one outcome label after review.

- `scanner-appeal: corrected` means a review changed the disputed finding or score. Verify the correction against the same revision or package.
- `scanner-appeal: upheld` means a review reproduced the result and found the disputed finding or score correct.
- `scanner-appeal: closed without decision` covers cases such as duplicates, withdrawn reports, or cases with insufficient evidence where review has ended.

Remove an outcome label if the appeal returns to review. An appeal with no outcome label is pending even when the issue is closed.

From the repository checkout, export labeled issue metadata and run the report.

```sh
gh api --paginate --slurp 'repos/hashgraph-online/hol-guard/issues?state=all&per_page=100&labels=scanner-appeal' \
  | jq -e '[.[][] | select(has("pull_request") | not) | {number, labels: [.labels[].name]}]' \
  | python3 -m scripts.scanner_appeal_metrics
```

The report counts appeals, pending cases, and cases closed without a decision. Its overturn rate is the share of reviewed appeals that were corrected. With zero reviewed cases the rate is unknown. Publish the counts alongside the rate. The report covers labeled scanner appeals, so its rate describes reviewed submissions from that queue.

## Measure changes against the offline fixture set

### Check the MCP script warning

Run `uv run --no-sync python -m scripts.scanner_calibration --include-mcp-rules`
with the local MCP analyzer installed and remote analyzer credentials unset.
The three extra source examples are scanned as text. They cover a server
starting on stdio, a constant response and untrusted text inserted into a
script. Inspect the outcomes for `CISCO-MCP-SCRIPT-INJECTION` separately.
The local rule can confuse Python's FastMCP startup with VBScript's Run.
For a single script warning on a recognized literal stdio entry point,
the scanner masks the method name and rescans the entire file locally.
Only a clean second result clears that warning. Other calls, dynamic
arguments and any remaining script matches still need review.
If the analyzer could not run, the case counts as unavailable. Two benign
examples and one positive control are regression checks. They cannot estimate
the false alarm rate across repositories.

From a repository checkout with test dependencies installed, run `uv run --no-sync python -m scripts.scanner_calibration`. Save its JSON and pass `--baseline path/to/report.json` on the next run to see which fields changed for each fixture. When the fixture set changes, the comparison uses only cases with matching digests of their inputs and expected results. It lists new, removed, and redefined cases separately. Older reports without those digests can still be compared against the identical fixture set. Check `scoreVersion` before interpreting a score change.

Each calibration case records completed and applicable check counts, `checkCoveragePercent`,
`analyzerGapCount` and `coverageFingerprint`. A completed check can find a problem and earn
zero points. If `coveragePercent` drops, compare the fingerprints to see whether the checks
also changed. Comparisons skip these five measurements when an older baseline lacks them.

With the `cisco-mcp` dependency group installed, MCP containment available, and the
matching native scanner runtime installed, add `--include-behavior` to measure
accuracy in the high-confidence bucket. From a source checkout, build the native
runtime and explicitly select that executable with `HOL_GUARD_NATIVE=force` and
`HOL_GUARD_NATIVE_BINARY`. It runs read-only discovery
against a bundled local fixture while checking a labeled pair of workflow configurations. If the
analyzer or contained probe cannot produce high-confidence evidence, the two cases count as unavailable.
The default run uses static checks only.

Read `errorRateByConfidence` alongside the sample counts in `correctnessByConfidence`.
Each rate counts false positives and false negatives divided by evaluated labeled cases
at that level. Empty levels show `null`. Confidence describes the evidence available
for a scan. It has no assigned probability of being correct.

`maxConfidenceErrorIncrease` measures the largest rise in error rate from any lower
confidence level to a higher one. For example, if low confidence has 1 error in 10
and high confidence has 3 in 10, the increase is 0.20 (20 percentage points).
Zero means no observed increase. Fewer than two populated levels yield `null`.
Check the rule and integration breakdown before drawing conclusions because the
levels can contain different kinds of fixtures.

`evaluatedReproducibility` shows how often both runs returned identical measurements
for cases with a labeled outcome on either run. If only one run was available,
the pair counts as a difference in either order. The report includes `repeatOutcome`
when the second outcome changed. Cases unavailable on both runs stay outside this rate.
Accuracy and `labeledCaseCoverage` use the first run only.

Each fixture runs twice in separate temporary directories with a fixed observation time. The report counts false positives and negatives against the designated rule, reports unavailable scans separately, and shows how many labeled cases were correct at each confidence level. Ambiguous and incomplete fixtures stay outside the error-rate denominators. The report contains rule IDs and decision fields. Both modes use local fixtures with reserved domains.

Read `labeledCaseCoverage` alongside the error rates. A missing, unfinished, or unexpectedly inapplicable check is unavailable. `expectedNotApplicable` counts deliberate exceptions, such as a benign fixture whose MCP URL appears only in documentation. Those cases contribute to coverage because the scanner correctly recognized that the check did not apply. Compare only unchanged cases when the expected checks or corpus change.

The report breaks out errors by rule and integration type. The labeled cases cover insecure MCP URLs in standalone servers, Codex plugins, and portable Agent Plugins. They also cover broad GitHub Actions permissions on Codex plugins and invalid Agent Skill metadata. Treat those counts as regression checks for the cases in the report. Ecosystem-wide accuracy and appeal outcomes require additional labeled cases and reviewed maintainer reports. [Agent Plugins MCP configuration schema](https://agent-plugins.org/schemas/1.0.0/mcp.schema.json)

The [version and weights](../../src/codex_plugin_scanner/score_registry.py) and [decision logic](../../src/codex_plugin_scanner/universal_result.py) are available in source.
