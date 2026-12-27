"""A head ref is reported only where it could choose the code a privileged run checks out."""

from pathlib import Path

import pytest

from codex_plugin_scanner.checks.operational_security import check_no_privileged_untrusted_checkout

HEAD = "${{ github.event.workflow_run.head_sha }}"
HEADER = """on:
  workflow_run:
    workflows: [CI]
    types: [completed]
"""
CHECKOUT = "      - uses: actions/checkout@v5\n"


def _passes(tmp_path: Path, content: str) -> bool:
    workflow = tmp_path / ".github" / "workflows" / "monitor.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(content, encoding="utf-8")
    return check_no_privileged_untrusted_checkout(tmp_path).passed


def _job(steps: str, *, job: str = "", top: str = "") -> str:
    return f"{HEADER}{top}jobs:\n  monitor:\n    runs-on: ubuntu-latest\n{job}    steps:\n{steps}"


@pytest.mark.parametrize(
    "content",
    [
        # Issue 10415: the branch comparison only decides whether the job runs.
        _job(CHECKOUT, job="    if: github.event.workflow_run.head_branch == 'main'\n"),
        _job(CHECKOUT + "      - if: github.event.workflow_run.head_branch == 'main'\n        run: ./check.sh\n"),
        _job(CHECKOUT + "        # never use github.event.workflow_run.head_sha here\n"),
        _job(CHECKOUT, top=f"concurrency:\n  group: monitor-{HEAD}\n"),
    ],
)
def test_head_ref_that_cannot_select_a_checkout_passes(tmp_path: Path, content: str):
    assert _passes(tmp_path, content)


@pytest.mark.parametrize(
    "content",
    [
        _job(CHECKOUT + f"        with:\n          ref: {HEAD}\n"),
        _job(CHECKOUT + f"        with: {{ref: '{HEAD}'}}\n"),
        _job(
            CHECKOUT + "        with:\n          ref: ${{ env.REF || 'main' }}\n", job=f"    env:\n      REF: {HEAD}\n"
        ),
        _job(CHECKOUT + "        with:\n          ref: ${{ env['REF'] }}\n", top=f"env:\n  REF: {HEAD}\n"),
        _job(CHECKOUT + f"      - run: git checkout {HEAD}\n"),
        _job(CHECKOUT + f"      - run: git -C . checkout {HEAD}\n"),
        _job(CHECKOUT + f'      - env:\n          REF: {HEAD}\n        run: git switch --detach "${{REF:-main}}"\n'),
        _job(
            CHECKOUT
            + f"      - env:\n          REF: {HEAD}\n        run: |\n          git \\\n            reset --hard $REF\n"
        ),
        _job(
            CHECKOUT + f"      - env:\n          REF: {HEAD}\n        run: pip install git+https://example.com/a@$REF\n"
        ),
        # A repository script receives the ref and may check it out.
        _job(CHECKOUT + f"      - env:\n          REF: {HEAD}\n        run: ./sync.sh\n"),
        # The ref moves to the checkout through a step output, the environment or a file.
        _job(
            f'      - id: pick\n        run: echo "sha={HEAD}" >> "$GITHUB_OUTPUT"\n'
            + CHECKOUT
            + "        with:\n          ref: ${{ steps.pick.outputs.sha }}\n"
        ),
        _job(f'      - run: echo "REF={HEAD}" >> "$GITHUB_ENV"\n' + CHECKOUT + "      - run: ./sync.sh\n"),
        _job(CHECKOUT + f"      - run: echo {HEAD} > ref.txt\n      - run: git checkout $(cat ref.txt)\n"),
        _job(CHECKOUT + f"      - uses: example/other-checkout@v1\n        with:\n          commit: {HEAD}\n"),
        _job(CHECKOUT + f"      - run: echo {HEAD}\n      - uses: ./.github/actions/sync\n"),
        _job(CHECKOUT) + f"  call:\n    uses: ./.github/workflows/build.yml\n    with:\n      ref: {HEAD}\n",
        _job(CHECKOUT, job=f"    outputs:\n      ref: {HEAD}\n"),
        # A condition does not hide a real checkout in the same step.
        _job(
            CHECKOUT
            + "        if: github.event.workflow_run.head_branch == 'main'\n"
            + f"        with:\n          ref: {HEAD}\n"
        ),
        # Workflows that cannot be read as a job list keep the whole-file check.
        _job(CHECKOUT + f"        with:\n          ref: {HEAD}\n") + "  broken: [\n",
        f"{HEADER}jobs:\n  - uses: actions/checkout@v5\n    if: {HEAD}\n",
    ],
)
def test_head_ref_that_could_select_a_checkout_is_reported(tmp_path: Path, content: str):
    assert not _passes(tmp_path, content)


def test_a_ref_shared_through_an_alias_is_reported(tmp_path: Path):
    content = _job(
        CHECKOUT
        + "        if: &ref github.event.workflow_run.head_sha\n"
        + "      - uses: example/other-checkout@v1\n        with:\n          commit: *ref\n"
    )
    assert not _passes(tmp_path, content)


def test_nested_aliases_stay_bounded(tmp_path: Path):
    levels = "".join(f"  a{n}: &a{n} [{', '.join([f'*a{n - 1}'] * 9)}]\n" for n in range(1, 30))
    content = _job(CHECKOUT + f"        with:\n          ref: {HEAD}\n", top=f"x:\n  a0: &a0 [x]\n{levels}")
    assert not _passes(tmp_path, content)
