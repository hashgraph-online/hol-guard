"""Final coverage tests for remaining best_practices branches."""

import tempfile
from pathlib import Path
from unittest.mock import patch

FIXTURES = Path(__file__).parent / "fixtures"


def test_skill_frontmatter_empty_skills_dir():
    """Skills dir exists but contains no SKILL.md files (covers line 92)."""
    from codex_plugin_scanner.checks.best_practices import check_skill_frontmatter

    with tempfile.TemporaryDirectory() as tmpdir:
        d = Path(tmpdir)
        m = d / ".codex-plugin"
        m.mkdir()
        (m / "plugin.json").write_text('{"name":"t","version":"1.0.0","description":"t","skills":"skills"}')
        (d / "skills").mkdir()
        r = check_skill_frontmatter(d)
        assert r.passed
        assert "No SKILL.md files found" in r.message


def test_skill_frontmatter_oserror_in_loop():
    """OSError when reading SKILL.md inside the for loop (covers lines 104-105)."""
    from codex_plugin_scanner.checks.best_practices import check_skill_frontmatter

    with tempfile.TemporaryDirectory() as tmpdir:
        d = Path(tmpdir)
        m = d / ".codex-plugin"
        m.mkdir()
        (m / "plugin.json").write_text('{"name":"t","version":"1.0.0","description":"t","skills":"skills"}')
        s = d / "skills" / "bad"
        s.mkdir(parents=True)
        (s / "SKILL.md").write_text("---\nname: test\n---\ncontent")

        with patch(
            "codex_plugin_scanner.checks.best_practice_observations.read_skill_metadata",
            side_effect=OSError("mock permission denied"),
        ):
            r = check_skill_frontmatter(d)
            assert not r.passed
            assert r.findings[0].file_path == str(Path("skills/bad/SKILL.md"))
            assert "could not be read" in r.findings[0].description
