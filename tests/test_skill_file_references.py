"""Defensive validation of local links in standalone Agent Skills."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from codex_plugin_scanner.checks import skill_file_references
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.reporting import build_json_payload
from codex_plugin_scanner.scanner import scan_plugin

_FRONTMATTER = "---\nname: guide\ndescription: Guides the reader.\n---\n"


def _skill(tmp_path: Path, body: str) -> Path:
    root = tmp_path / "guide"
    root.mkdir()
    (root / "SKILL.md").write_text(_FRONTMATTER + body, encoding="utf-8")
    return root


def test_unparseable_bundled_metadata_keeps_reference_findings(tmp_path: Path) -> None:
    skill = tmp_path / "skills" / "map-reader"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(
        "---\nname: map-reader\ndescription: Read maps.\nmetadata: [unreported-value\n---\n[Map](missing.md)",
        encoding="utf-8",
    )

    checks, gaps = skill_file_references.check_bundled_skill_references(tmp_path, tmp_path, 1, set())
    assert [(gap.name, gap.status) for gap in gaps] == [("skill-optional-fields:1:1", "partial")]
    assert [f.rule_id for check in checks for f in check.findings] == ["SKILL_LOCAL_REFERENCE_UNAVAILABLE"]
    assert "unreported-value" not in repr((checks, gaps))


def test_bundled_skill_alias_is_excluded_when_scanned_as_standalone(tmp_path: Path) -> None:
    physical_folder = tmp_path / "skill-content"
    physical_folder.mkdir()
    skill = _skill(physical_folder, "[Overview](references/missing.md)")
    try:
        (tmp_path / "skills").symlink_to(physical_folder, target_is_directory=True)
    except (NotImplementedError, OSError):
        pytest.skip("symlinks are not supported in this environment")

    checks, gaps = skill_file_references.check_bundled_skill_references(tmp_path, tmp_path, 1, {skill.resolve()})

    assert checks == ()
    assert gaps == ()


def test_checks_commonmark_links_and_images_without_visiting_external_or_example_targets(tmp_path: Path) -> None:
    root = _skill(
        tmp_path,
        "[Guide](references/getting%20started.md#setup)\n\n"
        "![Icon][icon]\n\n"
        "[icon]: assets/sample.svg\n\n"
        "[Scripts](scripts/)\n\n"
        "[Remote](https://scanner-fixture.invalid/docs) and [section](#setup)\n\n"
        "`[Example](missing-inline.md)`\n\n"
        "```md\n[Example](missing-fenced.md)\n```\n\n"
        "<!-- [Comment](missing-comment.md) -->\n",
    )
    for directory in ("references", "assets", "scripts"):
        (root / directory).mkdir()
    (root / "references/getting started.md").touch()
    (root / "assets/sample.svg").touch()

    check, gap = skill_file_references.check_skill_file_references(root, "skill-file-references:0")
    assert gap is None
    assert check.passed
    assert check.message == "Checked 3 local Markdown reference(s)."
    assert check.findings == ()


def test_plain_resource_lines_are_checked_without_treating_examples_as_instructions(tmp_path: Path) -> None:
    body = (
        "Run the extraction script:\nscripts/extract.py\n\n"
        "./references/setup.md\n\nassets/icons/view.svg\n\n"
        "An example is scripts/example.py\n\n`references/sample.md`\n\n"
        "```text\nassets/mock.svg\n```\n\n<!-- scripts/hidden.py -->\n"
    )
    root = _skill(tmp_path, body)
    (root / "references").mkdir()
    (root / "references/setup.md").write_text("Read me", encoding="utf-8")
    check, gap = skill_file_references.check_skill_file_references(root, "skill-file-references:0")
    assert gap is None
    assert [item.line_number for item in check.findings] == [6, 10]
    assert "extract.py" not in repr(check.findings)
    documents, complete = skill_file_references.linked_skill_documents(_FRONTMATTER + body)
    assert complete and documents == {Path("references/setup.md"): 8}


def test_resource_lines_exclude_multiline_code_labels_and_image_descriptions() -> None:
    body = (
        "Example `code\nreferences/code.md\nend`\n"
        "[label\nreferences/label.md\nend](#guide)\n"
        "![image\nreferences/image.md\nend](#image)\n"
        "references/real.md\n**end**"
    )
    documents, complete = skill_file_references.linked_skill_documents(_FRONTMATTER + body)
    assert complete and documents == {Path("references/real.md"): 14}


def test_scanner_reports_missing_and_unbundled_targets_without_retaining_destinations(tmp_path: Path) -> None:
    root = _skill(
        tmp_path,
        "[Guide](references/retired.md)\n\n[Related notes](../shared-notes.md)\n\n![Preview](assets/local-note.md)\n",
    )
    sibling = tmp_path / "shared-notes.md"
    sibling.write_text("Sample shared notes", encoding="utf-8")
    (root / "assets").mkdir()
    (root / "assets/local-note.md").symlink_to(sibling)

    result = scan_plugin(root, ScanOptions(cisco_skill_scan="off", cisco_mcp_scan="off"))
    findings = [finding for finding in result.findings if finding.rule_id == "SKILL_LOCAL_REFERENCE_UNAVAILABLE"]
    assert [finding.line_number for finding in findings] == [5, 7, 9]
    assert all(finding.file_path == "SKILL.md" for finding in findings)
    assert "missing" in findings[0].description
    assert all("outside" in finding.description for finding in findings[1:])
    assert all(target not in repr(findings) for target in ("retired.md", "shared-notes.md", "local-note.md"))


@pytest.mark.parametrize("image_first", [True, False])
def test_link_to_folder_does_not_validate_image_of_same_folder(tmp_path: Path, image_first: bool) -> None:
    links = ["![Preview](assets/)", "[Files](assets/)"]
    root = _skill(tmp_path, "\n\n".join(links if image_first else reversed(links)))
    (root / "assets").mkdir()

    check, gap = skill_file_references.check_skill_file_references(root, "references")

    assert gap is None
    assert not check.passed
    assert [finding.line_number for finding in check.findings] == [5 if image_first else 7]
    assert "image" in check.findings[0].description


def test_reference_to_script_as_directory_is_not_a_valid_file_link(tmp_path: Path) -> None:
    root = _skill(tmp_path, "[Run](scripts/guide.py)\n\n[Directory](scripts/guide.py/)")
    (root / "scripts").mkdir()
    (root / "scripts/guide.py").touch()

    check, gap = skill_file_references.check_skill_file_references(root, "references")

    assert gap is None
    assert [finding.line_number for finding in check.findings] == [7]
    assert "guide.py" not in repr(check)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="requires named pipes")
def test_linked_pipe_is_not_a_bundled_reference(tmp_path: Path) -> None:
    root = _skill(tmp_path, "[Notes](references/notes.md)")
    (root / "references").mkdir()
    os.mkfifo(root / "references/notes.md")

    check, gap = skill_file_references.check_skill_file_references(root, "references")

    assert gap is None
    assert [finding.rule_id for finding in check.findings] == ["SKILL_LOCAL_REFERENCE_UNAVAILABLE"]
    assert "notes.md" not in repr(check)


def test_scan_limit_reports_partial_coverage_without_a_false_pass(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(skill_file_references, "_MAX_LOCAL_TARGETS", 1)
    root = _skill(tmp_path, "[One](one.md)\n\n[Two](two.md)\n")
    (root / "one.md").touch()
    (root / "two.md").touch()

    result = scan_plugin(root, ScanOptions(cisco_skill_scan="off", cisco_mcp_scan="off"))
    check = next(
        check
        for category in result.categories
        for check in category.checks
        if check.name == "Local skill file references"
    )
    assert not check.passed
    assert check.max_points == 0
    assert check.findings == ()
    payload = build_json_payload(result, source_revision="a" * 40)
    universal = payload["universal"]
    assert isinstance(universal, dict)
    coverage = universal["coverage"]
    assert any(
        gap["status"] == "partial" and gap["name"].startswith("skill-file-references:")
        for gap in coverage["analyzerGaps"]
    )


def test_unreadable_skill_reports_coverage_gap_without_the_error_contents(tmp_path: Path, monkeypatch) -> None:
    root = _skill(tmp_path, "[Guide](references/guide.md)\n")

    def unavailable(*args, **kwargs):
        raise OSError("private fixture text")

    monkeypatch.setattr(skill_file_references, "read_text_file_within_root", unavailable)
    check, gap = skill_file_references.check_skill_file_references(root, "skill-file-references:0")
    assert not check.passed
    assert gap is not None and gap.status == "unavailable"
    assert "private fixture text" not in repr((check, gap))


def test_nested_markdown_limit_preserves_findings_and_reports_partial_coverage(tmp_path: Path) -> None:
    depth = skill_file_references._MARKDOWN.options.maxNesting
    root = _skill(tmp_path, f"{'> ' * (depth - 1)}[Example](notes.md)\n")
    (root / "notes.md").touch()
    check, gap = skill_file_references.check_skill_file_references(root, "skill-file-references:0")
    assert gap is None
    assert check.message == "Checked 1 local Markdown reference(s)."

    (root / "SKILL.md").write_text(
        _FRONTMATTER + f"[Guide](guide.md)\n\n{'> ' * depth}[Example](notes.md)\n",
        encoding="utf-8",
    )
    check, gap = skill_file_references.check_skill_file_references(root, "skill-file-references:0")
    assert not check.passed
    assert [finding.line_number for finding in check.findings] == [5]
    assert gap is not None and gap.status == "partial"
    assert "nesting limit" in gap.message


def test_nested_inline_label_limit_reports_partial_coverage(tmp_path: Path) -> None:
    depth = skill_file_references._MARKDOWN.options.maxNesting
    root = _skill(tmp_path, f"{'[' * depth}Notes{']' * depth}(notes.md)\n")
    (root / "notes.md").touch()
    check, gap = skill_file_references.check_skill_file_references(root, "skill-file-references:0")
    assert gap is None
    assert check.message == "Checked 1 local Markdown reference(s)."

    (root / "SKILL.md").write_text(
        _FRONTMATTER + f"[Guide](guide.md)\n\n{'[' * (depth + 1)}Notes{']' * (depth + 1)}(notes.md)\n",
        encoding="utf-8",
    )
    check, gap = skill_file_references.check_skill_file_references(root, "skill-file-references:0")
    assert not check.passed
    assert [finding.line_number for finding in check.findings] == [5]
    assert gap is not None and gap.status == "partial"
    assert "nesting limit" in gap.message


def test_multiline_image_description_does_not_claim_a_block_offset(tmp_path: Path) -> None:
    root = _skill(tmp_path, "a\nb\n![x [Setup](help.md)](https://example.org/map.png)\n[More](more.md)")
    check, gap = skill_file_references.check_skill_file_references(root, "skill-file-references:0")
    assert gap is None
    assert [finding.line_number for finding in check.findings] == [None, 8]


def test_checks_nested_markdown_references_inside_image_descriptions(tmp_path: Path) -> None:
    root = _skill(
        tmp_path,
        "![![Preview](assets/local.svg) [Guide](references/guide.md)](https://scanner-fixture.invalid/preview.png)\n",
    )
    check, gap = skill_file_references.check_skill_file_references(root, "skill-file-references:0")
    assert gap is None
    assert [finding.line_number for finding in check.findings] == [5, 5]
    assert all("missing" in finding.description for finding in check.findings)
    assert "local.svg" not in repr(check.findings)
    assert "guide.md" not in repr(check.findings)


def test_markdown_input_limit_applies_before_parse_and_counts_utf8_bytes(tmp_path: Path, monkeypatch) -> None:
    def unexpected_parse(*args, **kwargs):
        raise AssertionError("oversized Markdown should not reach the parser")

    monkeypatch.setattr(skill_file_references, "_MAX_MARKDOWN_BYTES", 8)
    root = _skill(tmp_path, "Shëlle!")
    check, gap = skill_file_references.check_skill_file_references(root, "skill-file-references:0")
    assert check.passed
    assert gap is None

    monkeypatch.setattr(skill_file_references._MARKDOWN, "parse", unexpected_parse)
    (root / "SKILL.md").write_text(_FRONTMATTER + "Shëlle ü", encoding="utf-8")
    check, gap = skill_file_references.check_skill_file_references(root, "skill-file-references:0")
    assert not check.passed
    assert gap is not None and gap.status == "partial"
    assert "input limit" in gap.message
