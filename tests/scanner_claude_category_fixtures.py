"""Synthetic, non-sensitive inputs shared by the Claude category parity tests."""

from __future__ import annotations

from dataclasses import asdict, replace
from pathlib import Path

from codex_plugin_scanner.checks import claude_native
from codex_plugin_scanner.ecosystems.types import Ecosystem, NormalizedPackage
from codex_plugin_scanner.models import CheckResult
from tests import scanner_claude_historical as claude


def _write(root: Path, path: str, text: str) -> Path:
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return target


def cases(root: Path) -> list[tuple[list[NormalizedPackage], bool, bool]]:
    manifest = _write(root, ".claude-plugin/plugin.json", "{}")
    marketplace = _write(root, ".claude-plugin/marketplace.json", "{}")
    _write(root, "hooks/hooks.json", '{"hooks":{"Stop":[{"synthetic":"PRIVATE_HOOK_VALUE"}]}}')
    _write(root, "hooks/empty.json", '{"hooks":{}}')
    _write(root, "hooks/mixed.json", '{"hooks":{"Stop":[],"SessionStart":1}}')
    _write(root, "hooks/malformed.json", "{")
    _write(root, "hooks/duplicates.json", '{"hooks":null,"hooks":{"Stop":[]}}')
    _write(root, "skills/good.md", " \n---\nname: x\ndescription: PRIVATE_SKILL_VALUE\n---\nbody")
    _write(root, "skills/__hol_scanner_slot_0__.md", "---\nname: x\n---\nbody")
    good = NormalizedPackage(
        ecosystem=Ecosystem.CLAUDE,
        package_kind="single-plugin",
        root_path=root,
        manifest_path=manifest,
        raw_manifest={
            "name": "PRIVATE_MANIFEST_NAME",
            "version": "v1",
            "path": "./relative",
            "unused": "PRIVATE_MANIFEST_VALUE",
        },
        components={
            "hooks": ("hooks/hooks.json", "hooks/empty.json", "hooks/duplicates.json"),
            "skills": ("skills/good.md",),
        },
    )
    bad = replace(
        good,
        manifest_path=marketplace,
        marketplace_manifest_path=marketplace,
        manifest_entry_index=7,
        marketplace_conflicting_components=("hooks", "skills"),
        marketplace_hooks_invalid=True,
        raw_manifest={
            "name": "\u00a0",
            "version": None,
            "path": "PRIVATE_PATH_VALUE",
            "children": [{"directory": "other", "path": ""}, {"pluginPath": "/else", "path": "bad"}],
        },
        components={
            "hooks": ("hooks/mixed.json", "hooks/malformed.json", "hooks/missing.json"),
            "skills": ("skills/__hol_scanner_slot_0__.md", "skills/missing.md"),
        },
    )
    minimal = replace(good, manifest_path=None, raw_manifest={"name": False}, components={})
    catalog = replace(
        good,
        package_kind="marketplace",
        manifest_path=marketplace,
        raw_manifest={
            "name": "catalog",
            "strict": True,
            "plugins": [{"strict": False}, {}, None, {"strict": "false"}, {"strict": None}],
        },
    )
    missing = replace(catalog, raw_manifest={"strict": None, "plugins": "PRIVATE_INVALID_PLUGINS"})
    valid = replace(catalog, raw_manifest={"name": "catalog", "plugins": [None, {}, {"strict": True}]})
    return [
        ([good], True, False),
        ([bad], True, False),
        ([minimal], True, False),
        ([bad], False, False),
        ([catalog], True, False),
        ([missing], True, False),
        ([valid], True, False),
        ([good, bad, bad], True, True),
        ([good, good], True, True),
    ]


def legacy(packages: list[NormalizedPackage], include_components: bool, shared: bool) -> tuple[CheckResult, ...]:
    if shared:
        return claude._legacy_run_shared_claude_checks(packages)
    return claude._legacy_run_claude_checks(packages[0], include_components=include_components)


def _token(index: int) -> str:
    return f"__hol_scanner_slot_{index}__"


def oracle_vectors(root: Path) -> list[dict[str, object]]:
    """Pin the old result rows to the exact new finite facts, with private labels replaced by slots."""
    vectors = []
    for packages, include, shared in cases(root):
        prepared = claude_native.prepare_claude_facts(packages, include_components=include, shared=shared)
        assert prepared is not None
        facts, slots = prepared
        checks = []
        for check in legacy(packages, include, shared):
            item = asdict(check)
            for finding in item["findings"]:
                path = finding["file_path"]
                assert path is not None
                marker = _token(slots.index(path))
                if finding["rule_id"] == "CLAUDE_SKILL_FRONTMATTER_INVALID":
                    assert finding["description"].startswith(path)
                    finding["description"] = marker + finding["description"][len(path) :]
                if finding["rule_id"] == "CLAUDE_MARKETPLACE_COMPONENTS_CONFLICT":
                    for index, label in enumerate(slots):
                        phrase = f"fields present: {label}."
                        if phrase in finding["description"]:
                            finding["description"] = finding["description"].replace(
                                phrase, f"fields present: {_token(index)}.", 1
                            )
                            break
                finding["file_path"] = marker
                assert finding.pop("review_gap") is None
            checks.append(item)
        vectors.append({"facts": facts, "slot_count": len(slots), "checks": checks})
    return vectors
