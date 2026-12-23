"""Tell test and CI files apart from the files an MCP server can run."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from ..checks.security_test_values import is_test_surface
from ..path_support import read_text_file_within_root

# Folders that configure a repository host, a CI service or the author's own agent.
_PROJECT_TOOLING_DIRS = frozenset({".circleci", ".claude", ".github", ".gitlab", ".husky"})
_TEST_TOOL_CONFIG = re.compile(
    r"(?:ava|cypress|eslint|jest|karma|playwright|vitest)\.(?:config|setup|workspace)\.", re.IGNORECASE
)
_INSTALL_SCRIPTS = ("preinstall", "install", "postinstall", "prepare", "start")
_PACKAGE_ENTRIES = ("main", "module", "browser", "bin", "exports", "imports", "openclaw")
_MAX_REFERENCES = 20_000

_JS_COMMENT_LINE = re.compile(r"^[ \t]*(?://|/?\*[ \t/*]).*$", re.MULTILINE)
_PY_COMMENT_LINE = re.compile(r"^[ \t]*#.*$", re.MULTILINE)
_PATH_TOKEN = re.compile(r"[\w.@-]*(?:[/\\]+[\w.@-]+)+|[\w.@-]+(?=[/\\])")
# Quoted, so that a method call such as pattern.test(value) is not a file name.
_DOTTED_NAME = re.compile(r"[\"'`\s]([\w@-]+(?:\.[\w@-]+)+)(?=[\"'`\s])")
_PYTHON_FROM = re.compile(r"^[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t(]+(\w+(?:[ \t]*,[ \t]*\w+)*)?", re.MULTILINE)
_PYTHON_IMPORT = re.compile(r"^[ \t]*import[ \t]+([\w., \t]+)", re.MULTILINE)
# A folder name on its own is a path only when it is joined to one: join(root, "tests").
_JOINED_NAME = re.compile(r"(?:[,/]|\b(?:join|resolve|joinpath|Path)[ \t]*\()\s*[\"'`]([\w.-]+)[\"'`]")
_BARE_NAME = re.compile(r"[\"']([\w.-]+)[\"']")
_SOURCE_SUFFIX = re.compile(r"(?:\.d)?\.(?:cjs|cts|js|json|jsx|mjs|mts|py|ts|tsx)$")


def is_development_file(relative_path: Path) -> bool:
    """Return whether a path is a test, a CI file or project tooling by its location."""
    return (
        any(_is_development_dir(part) for part in relative_path.parts[:-1])
        or is_test_surface(relative_path)
        or _TEST_TOOL_CONFIG.match(relative_path.name) is not None
    )


def published_paths(scan_root: Path, config_path: Path) -> tuple[str, ...] | None:
    """Return what npm publishes for a registry entry that installs this folder's own package.

    ``None`` means that the published files are unknown, so nothing can be left out.
    Exclusions and wildcards are read as "published" because that keeps more files.
    """
    if config_path.name != "server.json" or config_path.parent.resolve() != scan_root.resolve():
        return None
    entry, package = _read_object(config_path), _read_object(scan_root / "package.json")
    installs = entry.get("packages")
    files = package.get("files")
    if not isinstance(installs, list) or not installs or not isinstance(files, list) or entry.get("remotes"):
        return None
    if not all(
        isinstance(item, dict)
        and item.get("registryType") == "npm"
        and isinstance(item.get("identifier"), str)
        and item["identifier"] == package.get("name")
        for item in installs
    ):
        return None
    bundled = package.get("bin")
    declared = [*files, package.get("main"), *(bundled.values() if isinstance(bundled, dict) else [bundled])]
    paths = {"package.json"}
    for value in declared:
        if value is None or (isinstance(value, str) and value.startswith("!")):
            continue
        if not isinstance(value, str):
            return None
        fixed = re.split(r"[*?\[{(]", value, maxsplit=1)
        path = fixed[0] if len(fixed) == 1 else fixed[0].rpartition("/")[0]
        parts = [part for part in path.split("/") if part not in {"", "."}]
        if not parts or ".." in parts:
            return None
        paths.add("/".join(parts))
    return tuple(sorted(paths))


def is_published(relative_path: Path, paths: tuple[str, ...]) -> bool:
    name = relative_path.as_posix()
    return any(name == path or name.startswith(f"{path}/") or _without_suffix(name) == path for path in paths)


def _read_object(path: Path) -> dict[str, object]:
    try:
        value = json.loads(read_text_file_within_root(path.parent, path))
    except (OSError, ValueError, RecursionError):
        return {}
    return value if isinstance(value, dict) else {}


def referenced_development_files(
    *, scan_root: Path, config_path: Path, shipped: Sequence[Path], development: Iterable[Path]
) -> tuple[Path, ...]:
    """Return development files that the server configuration, package entries or shipped code can reach.

    This errs towards keeping a file. A reference to a folder keeps everything in it,
    and a kept file can bring in others.
    """
    scan_root = scan_root.resolve()
    pending = {path: _without_suffix(_name_within(scan_root, path).lower()) for path in development}
    kept: list[Path] = []
    unread = [config_path, *(path for path in shipped if path != config_path)]
    while unread and pending:
        found = _References()
        for path in unread:
            _collect(path, scan_root, found, is_config=path == config_path)
            if len(found.from_root) + len(found.anywhere) > _MAX_REFERENCES:
                return (*kept, *pending)
        unread = [path for path, name in pending.items() if found.reach(name)]
        for path in unread:
            del pending[path]
        kept.extend(unread)
    return tuple(kept)


def _name_within(root: Path, path: Path) -> str:
    try:
        return path.resolve().relative_to(root).as_posix()
    except (OSError, RuntimeError, ValueError):
        return path.name


@dataclass(slots=True)
class _References:
    """Paths named by source files, lower case and without a source suffix."""

    from_root: set[str] = field(default_factory=set)
    anywhere: set[str] = field(default_factory=set)

    def reach(self, name: str) -> bool:
        """Match the file itself or a folder that contains it."""
        parts = name.split("/")
        if any("/".join(parts[:end]) in self.from_root for end in range(1, len(parts) + 1)):
            return True
        return any(
            "/".join(parts[start:end]) in self.anywhere
            for start in range(len(parts))
            for end in range(start + 1, len(parts) + 1)
        )

    def add(self, token: str, *folders: tuple[str, ...]) -> None:
        """Record a path as seen from each folder, and from its first test or CI folder on."""
        parts = [part for part in re.split(r"[/\\]+", _without_suffix(token.lower())) if part and part != "."]
        for folder in folders:
            resolved = list(folder)
            for part in parts:
                if part != "..":
                    resolved.append(part)
                elif resolved:
                    resolved.pop()
            if resolved != list(folder):
                self.from_root.add("/".join(resolved))
        for index, part in enumerate(parts):
            if _is_development_dir(part) or is_test_surface(Path(f"{part}.js")):
                self.anywhere.add("/".join(parts[index:]))
                break


def _is_development_dir(name: str) -> bool:
    return name.lower() in _PROJECT_TOOLING_DIRS or is_test_surface(Path(name, "_"))


def _without_suffix(path: str) -> str:
    return _SOURCE_SUFFIX.sub("", path)


def _collect(path: Path, scan_root: Path, found: _References, *, is_config: bool) -> None:
    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
        folder = tuple(part.lower() for part in path.parent.relative_to(scan_root).parts)
    except (OSError, ValueError):
        return
    suffix = path.suffix.lower()
    if suffix == ".json" and not is_config:
        # Test runners and compilers list their own folders in JSON. Only a
        # package's entry points and install scripts lead to code that runs.
        if path.name != "package.json":
            return
        content = _package_entries(content)
    elif suffix == ".py":
        content = _PY_COMMENT_LINE.sub("", content)
    elif suffix != ".json":
        content = _JS_COMMENT_LINE.sub("", content)

    for token in _PATH_TOKEN.findall(content):
        if token.startswith("."):
            found.add(token, folder, ())
        else:
            found.add(token)
    for token in _DOTTED_NAME.findall(content):
        found.add(token)
        found.add(token.replace(".", "/"))
    for name in (_BARE_NAME if suffix == ".json" else _JOINED_NAME).findall(content):
        found.add(name)
    if suffix == ".py":
        for module, names in _PYTHON_FROM.findall(content):
            _add_module(found, folder, module)
            for name in re.findall(r"\w+", names):
                _add_module(found, folder, f"{module}.{name}" if module.strip(".") else f"{module}{name}")
        for modules in _PYTHON_IMPORT.findall(content):
            for module in re.findall(r"[\w.]+", modules):
                _add_module(found, folder, module)


def _add_module(found: _References, folder: tuple[str, ...], module: str) -> None:
    name = module.lstrip(".")
    levels = len(module) - len(name)
    if name:
        base = folder[: max(len(folder) - levels + 1, 0)] if levels else folder
        found.add(name.replace(".", "/"), base, ())


def _package_entries(content: str) -> str:
    try:
        package = json.loads(content)
    except (ValueError, RecursionError):
        return content
    if not isinstance(package, dict):
        return ""
    entries = {key: package[key] for key in _PACKAGE_ENTRIES if key in package}
    scripts = package.get("scripts")
    if isinstance(scripts, dict):
        entries["scripts"] = {key: scripts[key] for key in _INSTALL_SCRIPTS if key in scripts}
    return json.dumps(entries, ensure_ascii=False)
