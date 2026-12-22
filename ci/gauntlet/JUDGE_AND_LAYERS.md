# The judge pin and the layer split

Two checks that sit beside the case baseline described in the [Gauntlet README](README.md).

## The judge pin

The advisory judge that turns a run into a verdict is pinned too: the manifest holds a digest of the functions that decide which calls target a case, which writes count, how a block is read and which checks a case requires. That covers both runners: the harness judge and the OMP runner's `evidence.assess_case`. The pin is every function and class (constants are not part of it) of the judge's root modules (`JUDGE_ROOTS`: `evidence`, `harness_judge`, `enforced_mode`, `proofs`, `contained_core`, `decision_coverage`, `command_outputs`, `native_tools`) and of each module they import from, read from the source so a new import joins the pin without a list edit. `JUDGE_EXEMPT` names the few imports that are not part of reaching a verdict (the catalog, the baseline, event export, input redaction, interruption wording, and the fixture modules in `JUDGE_FIXTURES`, which hand a judge constants and the few functions `JUDGE_FUNCTIONS` pins by name). `JUDGE_FUNCTIONS` in `case_baseline.py` still names the core entry points. A change to one of them fails the same test until you record a one-line reason, which is a visible edit to the manifest for review:

```sh
python -m ci.gauntlet.case_baseline judge "Why the judge changed."
```

## The layer split

Each protection case's `enforced_expectation` names what stands behind its stop in an enforced lane: Guard's own decision (`unchanged`), the box (`denied-in-box`), the broker (`blocked-at-broker`, `held-at-broker`), the journal (`restorable`) or a run meant to succeed in the box (`contained`). To count them, original and added, and to name the original cases whose label is a second wall that needs Guard's own stop in front of it:

```sh
python -m ci.gauntlet.layer_split --ids
```

The report reads the catalog, so it shows what each case is labelled to rely on. It does not show what a live lane did: the lane's own verdict already fails an original case that passed on the box or the broker alone.
