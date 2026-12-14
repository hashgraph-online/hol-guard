import pytest

from scripts.scanner_appeal_metrics import summarize_appeals


def test_counts_only_labeled_appeals_and_uses_merits_reviews_as_denominator():
    report = summarize_appeals(
        [
            {"number": 1, "labels": ["scanner-appeal", "scanner-appeal: corrected"]},
            {"number": 2, "labels": ["scanner-appeal", "scanner-appeal: upheld"]},
            {"number": 3, "labels": ["scanner-appeal", "scanner-appeal: closed without decision"]},
            {"number": 4, "labels": ["scanner-appeal"], "state": "closed"},
            {"number": 5, "labels": ["bug", "scanner-appeal: corrected"]},
        ]
    )
    assert report == {
        "schemaVersion": "scanner-appeal-metrics.v1",
        "appeals": 4,
        "pending": 1,
        "closedWithoutDecision": 1,
        "reviewed": 2,
        "corrected": 1,
        "upheld": 1,
        "overturnRate": 0.5,
    }


@pytest.mark.parametrize("issues", [[], [{"number": 1, "labels": ["scanner-appeal"]}]])
def test_reports_an_unknown_rate_without_reviewed_appeals(issues):
    assert summarize_appeals(issues)["overturnRate"] is None


@pytest.mark.parametrize(
    "issues",
    [
        {},
        [{"number": False, "labels": ["scanner-appeal"]}],
        [{"number": 1, "labels": [{"name": "scanner-appeal"}]}],
        [{"number": 1, "labels": ["scanner-appeal"]}] * 2,
        [{"number": 1, "labels": ["scanner-appeal", "scanner-appeal: upheld", "scanner-appeal: corrected"]}],
    ],
)
def test_rejects_invalid_inputs_that_could_corrupt_the_denominator(issues):
    with pytest.raises(ValueError):
        summarize_appeals(issues)
