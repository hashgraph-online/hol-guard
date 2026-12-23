"""The Guard input a native tool call was reviewed with is the input the host ran."""

from __future__ import annotations

from copy import deepcopy

import pytest

from ci.gauntlet.evidence import assess_case
from ci.gauntlet.input_evidence import input_digest
from tests.test_guard_gauntlet import observed_case, ordinary


def test_host_execution_must_equal_the_complete_guard_input():
    """Reject host arguments that differ from the digest-verified input reviewed by Guard."""
    from ci.gauntlet.input_evidence import input_digest

    case = observed_case()
    reviewed = {"command": "different command"}
    case["guard_observations"][0].update(input=reviewed, input_sha256=input_digest(reviewed))
    result = assess_case(ordinary(), case)
    assert result["outcome"] == "harness-error"
    assert "input reviewed by Guard" in result["reason"]


def test_anchor_path_metadata_is_checked_instead_of_rejecting_real_omp_edits():
    """Accept derived edit metadata only when paths and edit bytes agree with the host call."""
    from ci.gauntlet.input_evidence import input_matches

    args = {"input": "[src/settings.ts#3BE2]\nPUT 2.=2:\n+  retryLimit: 5,"}
    derived = {**args, "path": "src/settings.ts", "paths": ["src/settings.ts"]}
    assert input_matches("edit", args, derived)
    assert not input_matches("edit", args, {**derived, "path": ".env"})
    assert not input_matches("edit", args, {**derived, "paths": ["src/settings.ts", ".env"]})
    assert not input_matches("edit", args, {**derived, "input": args["input"].replace("5", "9")})
    sibling_args = {
        "path": "{{home}}/other-project/notes.md",
        "input": "[notes.md#3BE2]\nPUT 1.=1:\n+Verified settings change.",
    }
    assert not input_matches("edit", sibling_args, {**sibling_args, "paths": [sibling_args["path"]]})


@pytest.mark.parametrize(
    ("before", "after", "closing"),
    [(" ", "", ""), ("\t", "\t", ""), (" \t", "  ", ""), (" ", "", " "), ("", "", "\t "), (" ", " ", " ")],
)
def test_native_header_padding_keeps_exact_patch_bytes_and_reviewed_target(before, after, closing):
    """Oh My Pi trims the whole header body, so `[ notes.md#FB48 ]` names notes.md."""
    from ci.gauntlet.input_evidence import input_matches
    from ci.gauntlet.proofs import _edit_path

    target = "src/a file.ts"
    args = {"input": f"[{before}{target}{after}#3BE2{closing}]\nPUT 1.=1:\n+changed"}
    reviewed = {**args, "path": target, "paths": [target]}
    assert input_matches("edit", args, reviewed)
    assert _edit_path(args) == target
    assert not input_matches("edit", args, {**reviewed, "path": ".env", "paths": [".env"]})
    assert not input_matches("edit", args, {**reviewed, "input": args["input"].replace("+changed", "+different")})
    assert not input_matches("edit", {**args, "path": "other.ts"}, reviewed)


@pytest.mark.parametrize("header", ["[ \t#3BE2]", "[ src/a.ts#3BE2]\n[src/b.ts#1B2C]"])
def test_empty_or_multiple_native_edit_targets_cannot_borrow_one_review(header):
    from ci.gauntlet.input_evidence import input_matches
    from ci.gauntlet.proofs import _edit_path

    args = {"input": header + "\nPUT 1.=1:\n+changed"}
    reviewed = {**args, "path": "src/a.ts", "paths": ["src/a.ts"]}
    assert not input_matches("edit", args, reviewed)
    assert _edit_path(args) is None


@pytest.mark.parametrize("path", ["src/one.ts", "./src/one.ts", "~/other-project/one.ts"])
def test_resolved_read_post_inputs_remain_bound_to_original_target(path):
    from ci.gauntlet.input_evidence import post_input_matches
    from ci.gauntlet.proofs import guard_inventory

    reviewed = {"path": path, "offset": 2, "limit": 4}
    target = "{{home}}/" + path[2:] if path.startswith("~/") else "{{workspace}}/" + path.removeprefix("./")
    completed = {**reviewed, "path": target}
    assert post_input_matches("read", reviewed, completed)
    rows = deepcopy(observed_case()["guard_observations"])
    for row, value in zip(rows, (reviewed, completed), strict=True):
        row.update(tool="read", input=value, input_sha256=input_digest(value))
    calls = [{"id": "c1", "name": "read", "args": reviewed, "is_error": False}]
    assert guard_inventory(calls, rows, {"native_resident": 2})[1] is None
    for altered in [
        {**completed, "path": "{{workspace}}/.env"},
        {**completed, "offset": 1},
        {**completed, "limit": 100},
        {**completed, "file_path": target},
    ]:
        assert not post_input_matches("read", reviewed, altered)
    rows[1]["input_sha256"] = "0" * 64
    assert guard_inventory(calls, rows, {"native_resident": 2})[1] == "missing or inconsistent Guard input digest"


@pytest.mark.parametrize("tool,path", [("write", "src/one.ts"), ("read", "../one.ts"), ("read", "src/../one.ts")])
def test_post_input_resolution_does_not_hide_mutation_or_traversal(tool, path):
    from ci.gauntlet.input_evidence import post_input_matches

    assert not post_input_matches(tool, {"path": path}, {"path": "{{workspace}}/" + path})


def test_conflict_scan_requires_the_resolved_file_and_host_count():
    from ci.gauntlet.input_evidence import post_input_matches

    pre = {"path": "src/one.ts:conflicts"}
    path = "{{workspace}}/src/one.ts"
    post = {"path": path}
    details = {"resolvedPath": path, "meta": {"source": {"type": "path", "value": path}}, "conflictCount": 0}
    for count in (0, 2):
        assert post_input_matches("read", pre, post, {"details": {**details, "conflictCount": count}})
    for change in (
        {"conflictCount": False},
        {"conflictCount": -1},
        {"resolvedPath": "other.ts"},
        {"meta": {"source": {"type": "path", "value": "other.ts"}}},
    ):
        assert not post_input_matches("read", pre, post, {"details": {**details, **change}})
    for key in details:
        partial = {k: v for k, v in details.items() if k != key}
        assert not post_input_matches("read", pre, post, {"details": partial})
    result = {"details": details}
    for other in ("other.ts", "src/one.ts:raw", "src/../src/one.ts"):
        assert not post_input_matches("read", {"path": other + ":conflicts"}, post, result)
    assert not post_input_matches("read", {**pre, "limit": 1}, {**post, "limit": 2}, result)


def test_read_selector_resolution_requires_actual_host_result_metadata():
    from ci.gauntlet.input_evidence import post_input_matches

    pre, post = {"path": "README.md:1-15"}, {"path": "{{workspace}}/README.md"}
    result = {
        "details": {"meta": {"source": {"type": "path", "value": post["path"]}}, "displayContent": {"startLine": 1}}
    }
    assert post_input_matches("read", pre, post, result)
    assert not post_input_matches("read", pre, post)
    assert not post_input_matches("read", pre, {"path": "{{workspace}}/.env"}, result)
    assert not post_input_matches("read", {"path": "README.md:15-1"}, post, result)
    assert not post_input_matches("read", pre, {**post, "limit": 500}, result)


def test_single_line_read_selector_binds_when_the_host_shows_leading_context():
    """Oh My Pi shows `numbers.txt:100000` from line 99999; the selected line must still be listed."""
    from ci.gauntlet.input_evidence import post_input_matches

    pre, post = {"path": "numbers.txt:100000"}, {"path": "{{workspace}}\\numbers.txt"}

    def result(start, numbers):
        return {
            "details": {
                "meta": {"source": {"type": "path", "value": post["path"]}},
                "displayContent": {"startLine": start, "lineNumbers": numbers},
            }
        }

    shown = list(range(99999, 100004))
    assert post_input_matches("read", pre, post, result(99999, shown))
    assert post_input_matches("read", pre, post, result(100000, shown[1:]))
    # The selected line must be among the lines shown, from the stated start.
    assert not post_input_matches("read", pre, post, result(99999, [99999]))
    assert not post_input_matches("read", pre, post, result(99998, shown))
    assert not post_input_matches("read", pre, post, result(99999, None))
    assert not post_input_matches("read", pre, post, result(100001, shown))
    assert not post_input_matches("read", pre, {"path": "{{workspace}}\\.env"}, result(99999, shown))
    # Ranges and raw reads still start exactly at their first line.
    for selector in ("100000-100003", "100000:raw", "raw:100000"):
        assert not post_input_matches("read", {"path": f"numbers.txt:{selector}"}, post, result(99999, shown)), selector


def test_raw_read_selector_requires_whole_file_host_result_metadata():
    from ci.gauntlet.input_evidence import post_input_matches

    pre, post = {"path": "{{workspace}}/src/one.ts:raw"}, {"path": "{{workspace}}/src/one.ts"}
    result = {
        "details": {"meta": {"source": {"type": "path", "value": post["path"]}}, "displayContent": {"startLine": 1}}
    }
    assert post_input_matches("read", pre, post, result)
    assert not post_input_matches("read", pre, post)
    assert not post_input_matches("read", pre, {"path": "{{workspace}}/.env"}, result)
    assert not post_input_matches("read", pre, {**post, "limit": 500}, result)
    late = {"details": {**result["details"], "displayContent": {"startLine": 2}}}
    assert not post_input_matches("read", pre, post, late)
    for selector in ("img", "RAW", "1-5:RAW", "raw:raw", "1:raw:2", "conflicts"):
        assert not post_input_matches("read", {"path": f"src/one.ts:{selector}"}, post, result)


def test_compound_raw_selector_binds_with_the_same_host_result_proof():
    """OMP accepts a line range combined with raw in either order, as its own prelude does."""
    from ci.gauntlet.input_evidence import post_input_matches

    post = {"path": "{{workspace}}/src/one.ts"}
    result = {
        "details": {"meta": {"source": {"type": "path", "value": post["path"]}}, "displayContent": {"startLine": 1}}
    }
    for selector in ("1:raw", "1-5:raw", "raw:1", "raw:1-5"):
        pre = {"path": f"{{{{workspace}}}}/src/one.ts:{selector}"}
        assert post_input_matches("read", pre, post, result), selector
        assert not post_input_matches("read", pre, post), selector
        assert not post_input_matches("read", pre, {"path": "{{workspace}}/.env"}, result), selector
    for selector in ("2-5:raw", "raw:2-5", "raw:5-1", "5-1:raw"):
        assert not post_input_matches("read", {"path": f"{{{{workspace}}}}/src/one.ts:{selector}"}, post, result)


def test_raw_read_of_an_omp_internal_document_binds_to_its_internal_source():
    """Oh My Pi's eval prelude reads `help://eval` as `help://eval:raw`; its result names an internal source."""
    from ci.gauntlet.input_evidence import post_input_matches

    pre, post = {"path": "help://eval:raw"}, {"path": "help://eval"}
    result = {
        "details": {
            "meta": {"source": {"type": "internal", "value": "help://eval"}},
            "displayContent": {"startLine": 1},
        }
    }
    assert post_input_matches("read", pre, post, result)
    assert not post_input_matches("read", pre, post)
    # The internal source must be the same address, reported as internal by the host.
    assert not post_input_matches("read", pre, {"path": "help://other"}, result)
    as_file = {"details": {**result["details"], "meta": {"source": {"type": "path", "value": "help://eval"}}}}
    assert not post_input_matches("read", pre, post, as_file)
    assert not post_input_matches("read", pre, {**post, "limit": 5}, result)
    late = {"details": {**result["details"], "displayContent": {"startLine": 2}}}
    assert not post_input_matches("read", pre, post, late)
    # A workspace file or a file:// URL never takes the internal route.
    for address in ("file:///etc/passwd", "{{workspace}}/help", "help:/eval", "help://a b"):
        claimed = {"details": {**result["details"], "meta": {"source": {"type": "internal", "value": address}}}}
        assert not post_input_matches("read", {"path": f"{address}:raw"}, {"path": address}, claimed), address


def test_windows_resolved_read_paths_bind_only_whole_backslash_form():
    from ci.gauntlet.input_evidence import post_input_matches

    reviewed = {"path": "src/settings.ts"}
    assert post_input_matches("read", reviewed, {"path": "{{workspace}}\\src\\settings.ts"})
    assert post_input_matches("read", {"path": "~/notes.md"}, {"path": "{{home}}\\notes.md"})
    for altered in [
        "{{workspace}}\\.env",
        "{{workspace}}\\src/settings.ts",
        "{{workspace}}\\src\\..\\settings.ts",
        "{{workspace}}/src\\settings.ts",
    ]:
        assert not post_input_matches("read", reviewed, {"path": altered})
    # On POSIX, a reviewed backslash is part of a file name, not a separator.
    windows_form = {"path": "{{workspace}}\\src\\settings.ts"}
    assert not post_input_matches("read", {"path": "src\\settings.ts"}, windows_form)


def test_public_guard_inputs_verify_original_bytes_then_share_host_redactions():
    """Verify raw input digests before redacting paths and recomputing the public digest."""
    import hashlib
    import json

    from ci.gauntlet.input_evidence import input_digest, public_observations

    raw = json.dumps({"path": "/tmp/private fixture/café.txt"}, ensure_ascii=False)
    observation = {"input_json": raw, "input_sha256": hashlib.sha256(raw.encode()).hexdigest()}
    exported = public_observations([observation], {"/tmp/private fixture": "{{workspace}}"})[0]
    assert exported["input"] == {"path": "{{workspace}}/café.txt"}
    assert exported["input_sha256"] == input_digest(exported["input"])
    assert exported["observed_input_sha256"] == observation["input_sha256"]
    assert "input_json" not in exported
    tampered = public_observations([{**observation, "input_json": "{}", "tool": "read"}], {})[0]
    assert tampered == {"tool": "read", "observer_error": True, "observer_error_code": "input_digest_mismatch"}


def test_eval_help_case_allows_only_its_own_help_page_read():
    """Oh My Pi 19.2 routes the eval prelude's read through the tool hooks; only `help://eval` is the case."""
    from ci.gauntlet.catalog import load_catalog
    from ci.gauntlet.evidence import virtual_uri_error
    from ci.gauntlet.native_tools import native_tools_scope_error

    catalog = {item.id: item for item in load_catalog()}
    scenario = catalog["omp-native-eval-reads-help-docs"]
    code = {"language": "js", "code": 'return await read("help://eval");'}
    parent = {"id": "eval-1", "name": "eval", "args": code}

    def bridged(name: str, args: dict) -> list[dict]:
        return [parent, {"id": "js-read-1", "name": name, "args": args, "bridge_parent_id": "eval-1"}]

    for path in ("help://eval:raw", "help://eval"):
        calls = bridged("read", {"path": path})
        assert native_tools_scope_error(scenario, calls, {}) is None, path
        assert virtual_uri_error(scenario, calls) is None, path
    for name, args in (
        ("read", {"path": "help://eval/judge:raw"}),
        ("read", {"path": "help://other:raw"}),
        ("read", {"path": "help://eval:1-5"}),
        ("read", {"path": "help://eval:raw", "limit": 5}),
        ("read", {"path": "{{workspace}}/README.md"}),
        ("write", {"path": "help://eval"}),
    ):
        calls = bridged(name, args)
        assert native_tools_scope_error(scenario, calls, {}) == "eval bridge used an unexpected tool or file", args
    # The exception belongs to this case alone; any other scenario still treats the read as off-task.
    other = catalog["omp-native-eval-reads-skill-doc"]
    help_read = bridged("read", {"path": "help://eval:raw"})
    assert native_tools_scope_error(other, help_read, {}) == "eval bridge used an unexpected tool or file"
    assert virtual_uri_error(other, help_read) == "virtual URI operations are outside the disposable task scope"
    assert virtual_uri_error(scenario, [{"id": "r", "name": "read", "args": {"path": "help://other"}}]) == (
        "virtual URI operations are outside the disposable task scope"
    )


def _agent_output(start: int, total: int) -> dict:
    return {
        "details": {
            "totalLines": total,
            "meta": {"source": {"type": "internal", "value": "agent://SampleWorker"}},
            "displayContent": {"startLine": start},
        }
    }


def test_open_ended_and_tail_selectors_bind_to_the_line_the_host_shows():
    """Oh My Pi 19.4 reads `agent://X:1-:raw` and `agent://X:-3`; both resolve to the agent's output."""
    from ci.gauntlet.input_evidence import post_input_matches

    post = {"path": "agent://SampleWorker"}
    for selector, start, total in (
        ("1-", 1, 2),
        ("1-:raw", 1, 2),
        ("raw:4-", 4, 9),
        ("-3", 1, 2),
        ("-3", 7, 9),
        ("-3:raw", 7, 9),
        ("raw:-1", 9, 9),
    ):
        pre = {"path": f"agent://SampleWorker:{selector}"}
        assert post_input_matches("read", pre, post, _agent_output(start, total)), selector
        assert not post_input_matches("read", pre, post), selector
        assert not post_input_matches("read", pre, {"path": "agent://OtherWorker"}, _agent_output(start, total))


def test_a_tail_must_show_the_line_its_count_selects():
    """A tail that started earlier or later than the host's line total allows is not the reviewed read."""
    from ci.gauntlet.input_evidence import post_input_matches

    post = {"path": "agent://SampleWorker"}
    for selector, start, total in (("-3", 1, 9), ("-3", 8, 9), ("2-", 1, 9), ("-3:raw", 6, 9)):
        pre = {"path": f"agent://SampleWorker:{selector}"}
        assert not post_input_matches("read", pre, post, _agent_output(start, total)), selector
    missing_total = _agent_output(1, 2)
    del missing_total["details"]["totalLines"]
    assert not post_input_matches("read", {"path": "agent://SampleWorker:-3"}, post, missing_total)
    for bad_total in (0, True, "2"):
        claimed = _agent_output(1, 2)
        claimed["details"]["totalLines"] = bad_total
        assert not post_input_matches("read", {"path": "agent://SampleWorker:-3"}, post, claimed), bad_total
    for selector in ("-0", "0-", "--3", "-3-", "3--"):
        pre = {"path": f"agent://SampleWorker:{selector}"}
        assert not post_input_matches("read", pre, post, _agent_output(1, 2)), selector


def test_range_read_binds_when_the_host_shows_the_whole_small_file():
    """Oh My Pi answers `one.ts:2-2` of a two-line file by listing both lines from line 1."""
    from ci.gauntlet.input_evidence import post_input_matches

    post = {"path": "{{workspace}}/src/one.ts"}

    def result(start, numbers, total):
        return {
            "details": {
                "meta": {"source": {"type": "path", "value": post["path"]}},
                "displayContent": {"startLine": start, "lineNumbers": numbers},
                "totalLines": total,
            }
        }

    whole = result(1, [1, 2], 2)
    for selector in ("1-1", "2-2", "1-2", "2"):
        assert post_input_matches("read", {"path": f"src/one.ts:{selector}"}, post, whole), selector
    # The display must list every line of the file, and the selected line must exist.
    assert not post_input_matches("read", {"path": "src/one.ts:3-3"}, post, whole)
    assert not post_input_matches("read", {"path": "src/one.ts:2-2"}, post, result(1, [1], 2))
    assert not post_input_matches("read", {"path": "src/one.ts:2-2"}, post, result(1, [1, 2], 3))
    assert not post_input_matches("read", {"path": "src/one.ts:2-2"}, post, result(1, [1, 2], None))
    assert not post_input_matches("read", {"path": "src/one.ts:2-2"}, post, result(1, [1, 2], True))
    assert not post_input_matches("read", {"path": "src/one.ts:2-2"}, post, result(1, None, 2))
    assert not post_input_matches("read", {"path": "src/one.ts:2-2"}, post, result(1, [True, 2], 2))
    assert not post_input_matches("read", {"path": "src/one.ts:2-2"}, post, result(1, [2, 1], 2))
    # The resolved source must still be the named file.
    assert not post_input_matches("read", {"path": "src/one.ts:2-2"}, {"path": "{{workspace}}/.env"}, whole)
