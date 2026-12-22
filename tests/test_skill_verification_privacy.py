"""Public skill checks should identify faults without repeating private inputs."""

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.verification import verify_plugin


def write_manifest(root: Path, skills: str) -> None:
    folder = root / ".codex-plugin"
    folder.mkdir()
    manifest = dict(name="demo", version="1.0.0", description="demo", skills=skills)
    (folder / "plugin.json").write_text(json.dumps(manifest), encoding="utf-8")


@pytest.mark.parametrize("skills", ["./private-marker", "../private-marker", "/private-marker"])
def test_invalid_skill_root_stays_private(tmp_path: Path, skills: str) -> None:
    write_manifest(tmp_path, skills)
    cases = verify_plugin(tmp_path).cases
    assert any(case.name == "skills directory" and not case.passed for case in cases)
    assert "private-marker" not in repr(cases)


def test_skill_errors_do_not_repeat_paths_links_or_read_errors(tmp_path: Path) -> None:
    write_manifest(tmp_path, "./skills")
    folder = tmp_path / "skills" / "private-marker"
    folder.mkdir(parents=True)
    (folder / "SKILL.md").write_text(
        "broken\n[missing](missing-marker)\n[external](../../../external-marker)", encoding="utf-8"
    )
    other = tmp_path / "skills" / "unreadable-marker"
    other.mkdir()
    (other / "SKILL.md").symlink_to(folder / "SKILL.md")
    cases = verify_plugin(tmp_path).cases
    failures = {case.classification: case.message for case in cases if not case.passed}
    assert "marker" not in repr(cases)
    assert str(tmp_path) not in repr(cases)
    assert "manifest 2 unreadable" in failures["frontmatter"]
    assert "manifest 1, link 1" in failures["reference"]
    assert "manifest 1, link 2" in failures["reference"]


@pytest.mark.parametrize(
    "content",
    [
        "Example\n---\nname: demo\ndescription: example\n---",
        "---\n# name: demo\n# description: example\n---",
        "---\nmetadata:\n  name: demo\n  description: example\n---",
        "---\nname: demo\ndescription: '  '\n---",
        "---\nname: demo\ndescription: [example]\n---",
        "---\nname: demo\ndescription: [broken\n---",
        "---\nname: demo\n'name': other\ndescription: example\n---",
        "---\nname: demo\n? !!str {=: name}\n: other\ndescription: example\n---",
        "---\nname: demo\ndescription: first\n? !!str {=: description}\n: second\n---",
        "---\nname: demo\ndescription: first\ndescription: second\n---",
        "---\nname: demo\ndescription: " + "a" * 32768 + "\n---",
    ],
)
def test_invalid_skill_metadata_is_rejected_privately(tmp_path: Path, content: str) -> None:
    write_manifest(tmp_path, "./skills")
    folder = tmp_path / "skills"
    folder.mkdir()
    (folder / "SKILL.md").write_text(content.replace("demo", "private-marker"), encoding="utf-8")
    result = verify_plugin(tmp_path)
    assert not result.verify_pass
    assert any(case.classification == "frontmatter" and not case.passed for case in result.cases)
    assert "private-marker" not in repr(result.cases)


@pytest.mark.parametrize("fields", ["{name: demo, description: example}", "name: demo\ndescription: |\n  ---\n  text"])
def test_valid_skill_yaml_is_recognized(tmp_path: Path, fields: str) -> None:
    write_manifest(tmp_path, "./skills")
    folder = tmp_path / "skills"
    folder.mkdir()
    (folder / "SKILL.md").write_text(f"---\n{fields}\n---\nBody", encoding="utf-8")
    assert any(case.name == "skill frontmatter" and case.passed for case in verify_plugin(tmp_path).cases)


def test_invalid_link_is_reported_without_losing_valid_links(tmp_path: Path) -> None:
    write_manifest(tmp_path, "./skills")
    folder = tmp_path / "skills"
    folder.mkdir()
    (folder / "guide.md").touch()
    (folder / "SKILL.md").write_text(
        "---\nname: demo\ndescription: demo\n---\n[guide](guide.md) [invalid](private-marker\x00)",
        encoding="utf-8",
    )
    cases = verify_plugin(tmp_path).cases
    failure = next(case for case in cases if case.classification == "reference")
    assert not failure.passed
    assert "private-marker" not in failure.message
    assert "link 2" in failure.message
    assert "link 1" not in failure.message
