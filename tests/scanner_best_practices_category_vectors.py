"""Compact historical parity oracle for complete best-practices vectors."""

from __future__ import annotations

import hashlib
import itertools
import json
from collections.abc import Callable
from dataclasses import asdict
from pathlib import Path

from codex_plugin_scanner.models import CheckResult


def category_digest(root: Path, evaluate: Callable[[Path], tuple[CheckResult, ...]]) -> tuple[int, str]:
    manifest_cases = (
        None,
        {},
        {"skills": True},
        {"skills": "../escape"},
        {"skills": "skills"},
        {"skills": "./skills"},
        {"skills": "./missing"},
        {"skills": "./other"},
    )
    skill_modes = ("absent", "empty", "valid", "invalid", "badname", "missingdesc", "longdesc")
    digest = hashlib.sha256()
    count = 0
    for index, (manifest, mode, readme, env, ignore) in enumerate(
        itertools.product(manifest_cases, skill_modes, (False, True), (False, True), (False, True))
    ):
        plugin = root / str(index) / "synthetic-skill"
        plugin.mkdir(parents=True)
        if manifest is not None:
            (plugin / ".codex-plugin").mkdir()
            (plugin / ".codex-plugin/plugin.json").write_text(json.dumps(manifest), encoding="utf-8")
        if mode != "absent":
            (plugin / "skills").mkdir()
            if mode != "empty":
                path = plugin / "SKILL.md" if manifest is None else plugin / "skills/SKILL.md"
                path.write_text(
                    {
                        "valid": "---\nname: synthetic-skill\ndescription: valid\n---\n",
                        "invalid": "text only",
                        "badname": "---\nname: BadName\ndescription: ok\n---\n",
                        "missingdesc": "---\nname: sample\n---\n",
                        "longdesc": "---\nname: synthetic-skill\ndescription: " + "a" * 1025 + "\n---\n",
                    }[mode],
                    encoding="utf-8",
                )
        if readme:
            (plugin / "README.md").touch()
        if env:
            (plugin / ".env").touch()
        if ignore:
            (plugin / ".codexignore").touch()

        # Only platform-native relative path separators vary. No order or score normalization.
        def portable(value: object) -> object:
            if isinstance(value, str):
                return value.replace("\\", "/")
            if isinstance(value, dict):
                return {key: portable(item) for key, item in value.items()}
            if isinstance(value, (tuple, list)):
                return [portable(item) for item in value]
            return value

        rows = portable([asdict(check) for check in evaluate(plugin)])
        digest.update(json.dumps(rows, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii"))
        digest.update(b"\n")
        count += 1
    return count, digest.hexdigest()
