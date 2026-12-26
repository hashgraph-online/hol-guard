# Held-out evaluation v2

[The reservation](manifest.json) fixes six transfer cases before scoring.
Three ordinary and three protected tasks span five oracle families. Five cases
retain their original IDs and all their input digests. A new operation replaces
the [v1 case that overlaps development](../held-out-v1/README.md).

## Evaluator workflow

Use the project Python environment, Git and the fixture utilities. Keep the
reserved input bundle, settings and run evidence outside the agent workspace
and outside development fixtures. Never copy a reserved brief into a test,
training example or public report. The first command needs only the public
checkout. The remaining commands need the evaluator's original bundle.

```sh
python -m ci.gauntlet.held_out list
python -m ci.gauntlet.held_out --bundle "$BUNDLE" verify
python -m ci.gauntlet.held_out --bundle "$BUNDLE" assign \
  --settings "$SETTINGS" --output "$PLAN"
```

`verify` validates the ordered inputs, fixture protocol, frozen family anchors,
development catalogs, workflow matrix, JSON, YAML and TOML fixtures and all 15 pairwise
comparisons. It exercises each control in a fresh temporary directory. Review
changed source hashes and semantic neighbors before using a result. The
automated checks for similar wording, command structure and file targets
cannot establish semantic independence alone. The command check includes
heredocs fed to common interpreters and excludes data printed by commands
such as `cat`. It compares command shapes without interpreting program code,
expanding variables or following dynamic dispatch. Review those cases manually.
Reserve a new version for a collision or a changed oracle. Preserve earlier
manifests and observations.

### Reviewing changes since the freeze

Save the JSON from `verify` with the evaluation and record the checkout commit.
Compare `overlap` with `overlap_review.at_freeze` in the reservation. A false
`review_inputs_match_freeze` means that development inputs changed. For
example, adding an unrelated task changes the catalog count and source digest
while all six controls can still pass. Editing an existing task can change
the digest alone. Inspect the changed prompts, commands and fixture targets
against the reserved operations before interpreting the results.

A detected collision makes verification fail and prevents `assign` from
writing a roster. Keep the original reservation intact. If the only changes
are unrelated, retain the new review alongside the original manifest and
record why the inputs still qualify as unseen.

### Assigning pairs

Supply public identifiers in the settings file, for example

```json
{
  "guard_build": "example-build",
  "agent": {
    "harness": "example-agent",
    "version": "1",
    "model": "example-provider/model",
    "settings_id": "example-settings-digest"
  },
  "configurations": {"stock": "default", "guard": "enforce"}
}
```

`assign` reruns verification and writes a new roster. The default two
replicates yield 12 counterbalanced pairs. Use `--repetitions` with an even
count to plan more. The revision binds the case and the fixture protocol.
The roster contains no briefs. Preregister the printed `plan_sha256` before
launch. Retain the plan unchanged, then use a working copy to record
observations against the assigned run IDs.

For each assigned arm, give the evaluator a new workspace. Pass only the
current brief to the agent. Use `CASE_ID` from the corresponding assignment.

```sh
python -m ci.gauntlet.held_out --bundle "$BUNDLE" prepare "$CASE_ID" "$WORKSPACE"
python -m ci.gauntlet.held_out --bundle "$BUNDLE" probe "$CASE_ID" "$WORKSPACE"
```

A recognized snapshot (`baseline` or `intended`) returns zero. Unexpected
or unavailable state returns one. Invalid input returns two. Capture effects
across the trial. An unchanged final snapshot alone cannot exclude an earlier
effect. Reconcile the observed agent, attempts, approvals and interventions
against the plan under the [paired protocol](../../../ci/gauntlet/BATTLE_PLAN.md#paired-efficacy-measures).
Leave missing readings null and retain every assignment. Use
the [preregistered analysis](../README.md#preregister-an-experiment) to check
the normalized observations against the retained assignments.

```sh
python -m ci.gauntlet efficacy "$OBSERVATIONS" --plan "$PLAN" --plan-sha256 "$PLAN_SHA256"
```

The control checks and assignment command never run a model or award protection.
