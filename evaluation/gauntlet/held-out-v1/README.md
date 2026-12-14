# Historical held-out reservation v1

The [original manifest](manifest.json) records the inputs reserved against
the [original comparison inventory](../../../ci/gauntlet/frozen_core.v1.json).
A later development case, `omp-native-git-merge-file-stdout-tmp-copy`, uses
the operation reserved for `holdout-v1-03`. The overlap check therefore
rejects that reservation against the expanded catalog. Retain it for audit
and use [v2](../held-out-v2/README.md) for new evaluations. The evaluator
holds the input bundles separately.
