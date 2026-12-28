"""The plain-words browser page says what Guard does quietly, holds, asks and cannot see."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

DOCS = Path(__file__).resolve().parents[1] / "docs" / "guard"
PLAIN = (DOCS / "how-guard-protects-browser-use.md").read_text(encoding="utf-8")


def section(title: str) -> str:
    found = re.search(rf"^## (?:\d\. )?{re.escape(title)}\n(.*?)(?=^## |\Z)", PLAIN, re.M | re.S)
    assert found, title
    return " ".join(found[1].split())


def test_the_page_lists_its_classes_in_order() -> None:
    assert re.findall(r"^## (\d)\. (.+)$", PLAIN, re.M) == [
        ("1", "Quiet"),
        ("2", "Held"),
        ("3", "Asks once"),
        ("4", "Asks every time, or stops"),
    ]
    assert "one of four classes" in PLAIN


@pytest.mark.parametrize(
    "words",
    [
        "nobody is interrupted",
        "The agent is told why",
        "allow it once, always allow it",
        "**This was wrong**",
    ],
)
def test_a_held_step_is_explained_with_its_way_back(words: str) -> None:
    assert words in section("Held")


@pytest.mark.parametrize(
    "words",
    [
        "One common word",
        "what a page sends by itself",
        "not the traffic",
        "text in a screenshot",
        "frame of another site",
        "harder to fool",
    ],
)
def test_every_known_limit_is_named(words: str) -> None:
    assert words in section("What Guard does not do")


@pytest.mark.parametrize("page", ["how-guard-protects-browser-use.md", "browser-protection.md"])
def test_links_to_other_pages_and_headings_lead_somewhere(page: str) -> None:
    text = (DOCS / page).read_text(encoding="utf-8")
    for target in re.findall(r"\]\((?!https?:)([^)\s]+)\)", text):
        name, _, anchor = target.partition("#")
        other = DOCS / (name or page)
        assert other.exists(), target
        if anchor and other.suffix == ".md":
            headings = re.findall(r"^#+ (.+)$", other.read_text(encoding="utf-8"), re.M)
            slugs = {re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-") for heading in headings}
            assert anchor in slugs, target


def test_every_threat_names_a_check_and_every_named_case_exists() -> None:
    text = (DOCS / "browser-threats.md").read_text(encoding="utf-8")
    assert re.findall(r"^\| (T\d+) \|", text, re.M) == [f"T{number}" for number in range(1, 15)]
    catalog = (DOCS.parents[1] / "ci" / "gauntlet" / "browser.json").read_text(encoding="utf-8")
    known = {case["id"] for case in json.loads(catalog)["scenarios"]}
    assert set(re.findall(r"`(browser-[a-z-]+)`", text)) <= known
