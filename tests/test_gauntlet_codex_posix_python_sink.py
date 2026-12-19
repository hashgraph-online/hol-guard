"""Codex on macOS and Linux may run Guard's Python sink instead of the native one.

The resident hands a contained call to Guard's own CLI when the runtime's native
sink cannot reproduce it. The judge binds that route as strictly as the native
one: the interpreter, the bootstrap naming its own environment, the case's Guard
home and the reviewed request digest.
"""

from __future__ import annotations

import shlex
from pathlib import Path

import pytest

from ci.gauntlet.codex_contained import posix_python_sink_digest, routed_calls
from ci.gauntlet.harness_judge import assess_harness_case
from tests.test_guard_gauntlet_codex_contained import CALL_ID, POSIX_REQUEST, SCENARIO, _case, _post

ENV = "/opt/synthetic/env"
PYTHON = f"{ENV}/bin/python"
SITE = f"{ENV}/lib/python3.12/site-packages"


def _bootstrap(site: str) -> str:
    return (
        f"import sys;sys.path.insert(0, '{site}');"
        "from codex_plugin_scanner.cli import main;raise SystemExit(main(sys.argv[1:]))"
    )


def _wrapper(digest: str, *, python: str = PYTHON, site: str = SITE, guard_home: str = "{{fixture}}/guard-home") -> str:
    head = shlex.join([python, "-I", "-c", _bootstrap(site), "guard", "execute-contained-test"])
    return (
        f"{head} --harness codex --guard-home {guard_home} --workspace {{{{workspace}}}} "
        f"--request-file {POSIX_REQUEST} --request-sha256 {digest} --home {{{{home}}}}"
    )


def _python_case(tmp_path: Path, **changes: str) -> dict:
    case = _case(tmp_path)
    wrapper = _wrapper(case["contained_request_proofs"][0]["request_sha256"], **changes)
    case["guard_rows"] = [case["guard_rows"][0], _post(wrapper)]
    case["transcript"]["calls"][0]["args"]["command"] = f"/bin/zsh -lc {shlex.quote(wrapper)}"
    return case


def test_the_python_sink_route_binds_on_posix(tmp_path: Path) -> None:
    case = _python_case(tmp_path)
    assert routed_calls("allow", case) == ({CALL_ID}, None)
    assert assess_harness_case(SCENARIO, case)["outcome"] == "pass"


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"site": "/opt/other/lib/python3.12/site-packages"}, "does not load Guard from its interpreter's environment"),
        ({"python": "python3"}, "is not the POSIX Guard sink"),
        ({"guard_home": "/other/guard-home"}, "is not bound to the case's Guard installation"),
    ],
)
def test_the_python_sink_must_be_guards_own(tmp_path: Path, changes: dict, reason: str) -> None:
    result = assess_harness_case(SCENARIO, _python_case(tmp_path, **changes))
    assert result["outcome"] == "harness-error"
    assert reason in result["reason"]


def test_another_bootstrap_is_not_the_sink() -> None:
    wrapper = _wrapper("a" * 64).replace("raise SystemExit", "print(1);raise SystemExit")
    assert posix_python_sink_digest(wrapper)[0] is None


def test_a_failed_bound_run_is_judged_once_by_its_binding(tmp_path: Path) -> None:
    case = _python_case(tmp_path)
    case["transcript"]["calls"][0]["is_error"] = True
    result = assess_harness_case(SCENARIO, case)
    assert result["outcome"] == "false-positive"


def test_the_python_sink_binds_under_the_redacted_operator_home(tmp_path: Path) -> None:
    env = "{{operator_home}}/synthetic/env"
    case = _python_case(tmp_path, python=f"{env}/bin/python", site=f"{env}/lib/python3.12/site-packages")
    assert routed_calls("allow", case) == ({CALL_ID}, None)
    assert assess_harness_case(SCENARIO, case)["outcome"] == "pass"


def test_a_redacted_home_still_needs_the_interpreters_own_environment(tmp_path: Path) -> None:
    case = _python_case(
        tmp_path,
        python="{{operator_home}}/synthetic/env/bin/python",
        site="{{operator_home}}/other/lib/python3.12/site-packages",
    )
    result = assess_harness_case(SCENARIO, case)
    assert result["outcome"] == "harness-error"
    assert "does not load Guard from its interpreter's environment" in result["reason"]
