#!/usr/bin/env python3
"""Stage the plugin-scanner distribution as a thin package that depends on hol-guard.

plugin-scanner ships no Python modules of its own. Its console scripts resolve
``codex_plugin_scanner`` from the exact hol-guard release it pins, so installing
both projects never puts two copies of the same files on disk.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    import tomli as tomllib

PROJECT_NAME = "plugin-scanner"
GUARD_PROJECT = "hol-guard"
DESCRIPTION = "Lint, verify, and gate plugin ecosystems for maintainers, CI, and publish workflows."
SCRIPTS = {
    "plugin-scanner": "codex_plugin_scanner.cli:main",
    "plugin-ecosystem-scanner": "codex_plugin_scanner.cli:main",
}
_COPIED_PROJECT_KEYS = ("requires-python", "license", "authors", "classifiers", "urls")
_SAFE_TEXT = re.compile(r"[^\"\\\n]*")
_EXTRA_NAME = re.compile(r"[a-z0-9][a-z0-9-]*")
_UNPUBLISHED_EXTRAS = frozenset({"dev"})

README = """# plugin-scanner

Lint, verify, and gate plugin ecosystems for maintainers, CI, and publish workflows.

`plugin-scanner` installs the matching `hol-guard` release and exposes its scanner as the
`plugin-scanner` and `plugin-ecosystem-scanner` commands. See the hol-guard project for
documentation.

## Upgrading from a release that bundled the scanner

Earlier `plugin-scanner` releases shipped the scanner modules themselves. When pip upgrades one of
those in place, removing the old package also removes the modules that `hol-guard` just installed.
If `plugin-scanner` then fails to start, reinstall it:

```bash
pipx reinstall plugin-scanner
```

or, in a virtual environment:

```bash
pip install --force-reinstall plugin-scanner
```
"""


def _quote(value: str) -> str:
    if _SAFE_TEXT.fullmatch(value) is None:
        raise ValueError(f"Unsupported character in package metadata: {value!r}")
    return f'"{value}"'


def _string_list(values: list[str]) -> str:
    return "[" + ", ".join(_quote(value) for value in values) + "]"


def _published_extras(project: dict) -> list[str]:
    """Extras plugin-scanner users install, each forwarded to the same hol-guard extra."""
    extras = sorted(name for name in project.get("optional-dependencies", {}) if name not in _UNPUBLISHED_EXTRAS)
    for name in extras:
        if _EXTRA_NAME.fullmatch(name) is None:
            raise ValueError(f"Unsupported extra name: {name!r}")
    return extras


def render_pyproject(source: dict) -> str:
    project = source["project"]
    version = project["version"]
    if not isinstance(version, str) or not version:
        raise ValueError("hol-guard pyproject.toml must state a static version")
    for key in _COPIED_PROJECT_KEYS:
        if key not in project:
            raise ValueError(f"hol-guard pyproject.toml is missing project.{key}")

    authors = ", ".join(
        "{ " + ", ".join(f"{field} = {_quote(author[field])}" for field in ("name", "email") if field in author) + " }"
        for author in project["authors"]
    )
    lines = [
        "[build-system]",
        'requires = ["hatchling<1.33"]',
        'build-backend = "hatchling.build"',
        "",
        "[project]",
        f"name = {_quote(PROJECT_NAME)}",
        f"version = {_quote(version)}",
        f"description = {_quote(DESCRIPTION)}",
        'readme = "README.md"',
        f"license = {_quote(project['license'])}",
        f"requires-python = {_quote(project['requires-python'])}",
        f"authors = [{authors}]",
        f"keywords = {_string_list(['plugin security', 'plugin scanner', 'mcp security', 'cli'])}",
        f"classifiers = {_string_list(project['classifiers'])}",
        f"dependencies = {_string_list([f'{GUARD_PROJECT}=={version}'])}",
        "",
        "[project.optional-dependencies]",
        *(
            f"{extra} = {_string_list([f'{GUARD_PROJECT}[{extra}]=={version}'])}"
            for extra in _published_extras(project)
        ),
        "",
        "[project.scripts]",
        *(f"{name} = {_quote(target)}" for name, target in SCRIPTS.items()),
        "",
        "[project.urls]",
        *(f"{_quote(name)} = {_quote(url)}" for name, url in project["urls"].items()),
        "",
        "[tool.hatch.build.targets.wheel]",
        "# Metadata and console scripts only: the modules come from the pinned hol-guard.",
        "bypass-selection = true",
        'core-metadata-version = "2.4"',
        "",
        "[tool.hatch.build.targets.sdist]",
        'core-metadata-version = "2.4"',
        'only-include = ["pyproject.toml", "README.md", "LICENSE"]',
        "",
    ]
    return "\n".join(lines)


def stage(repo_root: Path, output_dir: Path) -> Path:
    source = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    output_dir.mkdir(parents=True, exist_ok=False)
    (output_dir / "pyproject.toml").write_text(render_pyproject(source), encoding="utf-8")
    (output_dir / "README.md").write_text(README, encoding="utf-8")
    (output_dir / "LICENSE").write_bytes((repo_root / "LICENSE").read_bytes())
    return output_dir


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    print(stage(args.repo_root, args.output_dir))
    return 0


if __name__ == "__main__":
    sys.exit(main())
