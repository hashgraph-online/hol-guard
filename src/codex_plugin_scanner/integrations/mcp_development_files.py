"""Tell test and CI files apart from the files an MCP server can run."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from ..checks.security_test_values import is_test_surface
from ..path_support import read_text_file_within_root

# Folders that configure a repository host, a CI service or the author's own agent.
_PROJECT_TOOLING_DIRS = frozenset({".circleci", ".claude", ".github", ".gitlab", ".husky"})
_TEST_TOOL_CONFIG = re.compile(
    r"(?:ava|cypress|eslint|jest|karma|playwright|vitest)\.(?:config|setup|workspace)\.", re.IGNORECASE
)
_INSTALL_SCRIPTS = frozenset({"preinstall", "install", "postinstall", "prepare", "start"})
_PACKAGE_ENTRIES = ("main", "module", "browser", "bin", "exports", "imports", "openclaw")
_DEPENDENCY_KEYS = ("dependencies", "optionalDependencies")
_LOCAL_DEPENDENCY = ("file:", "link:", "portal:")
# JSON that only development tools read. Any other JSON can name code to load.
_DEVELOPMENT_JSON = re.compile(
    r"(?:package-lock|npm-shrinkwrap|biome|cspell|knip|lerna|nx|renovate|turbo|typedoc)\.json$"
    r"|\.(?:eslintrc|jscpd|mocharc|nycrc|prettierrc|swcrc)(?:\.json)?$"
    r"|jest\.config\.json$|release-please-config\.json$",
    re.IGNORECASE,
)
_COMPILER_JSON = re.compile(r"[jt]sconfig(?:\.[\w-]+)*\.json$", re.IGNORECASE)
_LAUNCHER_SUFFIXES = frozenset({".bash", ".bat", ".cmd", ".command", ".ps1", ".sh", ".zsh"})
_MAX_READ_BYTES = 1_000_000
_MAX_REFERENCES = 20_000
# Longer than any path a system can open.
_MAX_PATH_LENGTH = 4096
_MAX_FOLLOWED_FILES = 512
_MAX_SCRIPTS = 1000
_MAX_LINKED_FOLDERS = 64
_MAX_LINKS_FOLLOWED = 40
_MAX_INDEXED_NAMES = 400_000
_MAX_PATH_PARTS = 64
_MAX_TOTAL_CHARACTERS = 50_000_000

_JS_COMMENT_LINE = re.compile(r"^[ \t]*(?://|/?\*[ \t/*]).*$", re.MULTILINE)
_PY_COMMENT_LINE = re.compile(r"^[ \t]*#.*$", re.MULTILINE)
_PATH_TOKEN = re.compile(r"[\w.@/\\-]+")
# What follows a name that is only partly known: a wildcard, a placeholder or a joined string.
_NAME_CONTINUES = re.compile(r"[*?\[{$%]|[\"'`]\s{0,20}\+")
# Whole quoted text, and shell words, for names with a space or a character such as "+".
_QUOTED = tuple(re.compile(rf"(?<={quote})[^{quote}\n]+(?={quote})") for quote in "\"'`")
_SHELL_WORD = re.compile(r"(?:\\.|[^\s\"'`<>|&;\\])+")
# Quoted, so that a method call such as pattern.test(value) is not a file name.
_DOTTED_NAME = re.compile(r"[\"'`\s]([\w@-]+(?:\.[\w@-]+)+)(?=[\"'`\s])")
_PYTHON_FROM = re.compile(r"^[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t(]+(\w+(?:[ \t]*,[ \t]*\w+)*)?", re.MULTILINE)
_PYTHON_IMPORT = re.compile(r"^[ \t]*import[ \t]+([\w., \t]+)", re.MULTILINE)
# A folder name on its own is a path only when it is joined to one: join(root, "tests").
_JOINED_NAME = re.compile(r"(?:[,/]|\b(?:join|resolve|joinpath|Path)[ \t]*\()\s*[\"'`]([\w.-]+)[\"'`]")
_ASSIGNED_NAME = re.compile(r"(?<![=!<>])=\s*[\"'`]([\w.-]+)[\"'`]")
# A load whose path does not start with literal text can lead to any file.
_LITERAL_PATH = r"(?!\s*[\"'`](?:\.{1,2}/)*[\w@:])"
_COMPUTED_SCRIPT_LOAD = re.compile(rf"(?<![\w.$])(?:import|require)\s*\({_LITERAL_PATH}(?!\s*\))")
_COMPUTED_PYTHON_LOAD = re.compile(
    rf"\b(?:__import__|import_module|run_path|run_module)\({_LITERAL_PATH}(?!\s*[\"']\.)(?!\s*\))"
    r"|\bspec_from_file_location\("
)
_BARE_NAME = re.compile(r"[\"']([\w.-]+)[\"']")
_SHELL_VARIABLE = re.compile(r"\$\w+(?=[/\\])")
_ENTERED_FOLDER = re.compile(r"\b(?:cd|pushd)[ \t]+[\"']?([\w.-]+)")
_RUN_FILE = re.compile(r"\b(?:node|python[\d.]*|tsx|sh|bash)[ \t]+[\"']?([\w.-]+)")
# The arguments that follow a package runner in source code, in one string or in a list.
_PACKAGE_RUN = re.compile(
    r"(?:(?<![\w./-])(?:bun|npm|pnpm|yarn)(?:\.cmd)?(?![\w./-])|[\"'`](?:--)?run(?:-script)?[\"'`])([^;)]{1,120})"
)
_WORD = re.compile(r"[\w:.*@/-]+")
_TRAILING_COMMA = re.compile(r",(?=\s*[}\]])")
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


def is_launcher(path: Path, boundary: Path) -> bool:
    """Return whether a file is a shell script, which is not scanned but can start code that is."""
    suffix = path.suffix.lower()
    if suffix:
        return suffix in _LAUNCHER_SUFFIXES
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(boundary.resolve(strict=True))
        if not resolved.is_file():
            return True
        with resolved.open("rb") as file:
            return file.read(2) == b"#!"
    except (OSError, RuntimeError, ValueError):
        return True


def referenced_development_files(
    *,
    boundary: Path,
    scan_root: Path,
    config_path: Path,
    shipped: Sequence[Path],
    development: Sequence[Path],
    launchers: Sequence[Path] = (),
    linked_folders: Sequence[Path] = (),
) -> tuple[Path, ...]:
    """Return development files that the server configuration, package entries or shipped code can reach.

    This errs towards keeping a file. A reference to a folder keeps everything in it,
    and a kept file can bring in others. Launchers are followed in the same way.
    Nothing outside ``boundary`` is read.
    """
    if not development:
        return ()
    if len(linked_folders) > _MAX_LINKED_FOLDERS:
        return tuple(development)
    root = scan_root.resolve()
    launcher_set = set(launchers)
    found = _References(links=_folder_links(root, linked_folders))
    for path in (*development, *launchers):
        if not found.index(root, path, is_launcher=path in launcher_set):
            return tuple(development)
        if path.name == "package.json":
            name = _read_object(path).get("name")
            if isinstance(name, str):
                found.packages.setdefault(name, []).append(_folder_name(root, path))
    unread = [config_path, *(path for path in shipped if path != config_path)]
    kept: list[Path] = []
    characters = 0
    while unread:
        for path in unread:
            is_config, is_launcher = path == config_path, path in launcher_set
            content = _read(path, boundary)
            if content is not None:
                characters += len(content)
                _collect(path, content, root, found, is_config=is_config, is_launcher=is_launcher)
            # The target checks deal with any other file that cannot be read.
            if (
                (content is None and (is_config or is_launcher))
                or found.is_full()
                or characters > _MAX_TOTAL_CHARACTERS
            ):
                return tuple(development)
        found.follow_scripts()
        if found.is_full():
            return tuple(development)
        unread = found.take_reached()
        kept.extend(path for path in unread if path not in launcher_set)
        if len(kept) > _MAX_FOLLOWED_FILES:
            return tuple(development)
    return tuple(kept)


def _name_within(root: Path, path: Path, *below: str) -> str:
    try:
        return "/".join((*path.resolve().relative_to(root).parts, *below))
    except (OSError, RuntimeError, ValueError):
        return "/".join((path.name, *below))


def _folder_name(root: Path, path: Path) -> tuple[str, ...]:
    return tuple(part for part in _name_within(root, path.parent).lower().split("/") if part)


def _folder_links(root: Path, links: Iterable[Path]) -> dict[str, tuple[str, ...]]:
    """Map each linked folder to the folder it stands for, when both are in the scanned tree."""
    found: dict[str, tuple[str, ...]] = {}
    for link in links:
        try:
            target = link.resolve().relative_to(root).parts
        except (OSError, RuntimeError, ValueError):
            continue
        found[_name_within(root, link.parent, link.name).lower()] = tuple(part.lower() for part in target)
    return found


@dataclass(slots=True)
class _References:
    """The files that can be reached, and the names that lead to them.

    Names are lower case and without a source suffix. A name is removed once it is used,
    so the work depends on the number of names and not on how often they are mentioned.
    """

    links: dict[str, tuple[str, ...]]
    from_root: dict[str, list[Path]] = field(default_factory=dict)
    anywhere: dict[str, list[Path]] = field(default_factory=dict)
    launchers: dict[str, list[Path]] = field(default_factory=dict)
    packages: dict[str, list[tuple[str, ...]]] = field(default_factory=dict)
    indexed: int = 0
    is_unclear: bool = False
    reached: dict[Path, None] = field(default_factory=dict)
    taken: set[Path] = field(default_factory=set)
    commands: set[str] = field(default_factory=set)
    scripts: list[tuple[tuple[str, ...], dict[str, str]]] = field(default_factory=list)

    def index(self, root: Path, path: Path, *, is_launcher: bool) -> bool:
        """Add the names of a file and of the folders that hold it. Return whether there is room for them."""
        if is_launcher:
            self.launchers.setdefault(path.name.lower(), []).append(path)
        for name in {_name_within(root, path.parent, path.name), _name_within(root, path)}:
            parts = _without_suffix(name.lower()).split("/")
            if len(parts) > _MAX_PATH_PARTS:
                return False
            starts = [start for start, part in enumerate(parts) if _starts_development_path(part)]
            self.indexed += len(parts) * (len(starts) + 1)
            if self.indexed > _MAX_INDEXED_NAMES:
                return False
            for end in range(1, len(parts) + 1):
                self.from_root.setdefault("/".join(parts[:end]), []).append(path)
                for start in starts:
                    if start < end:
                        self.anywhere.setdefault("/".join(parts[start:end]), []).append(path)
        return True

    def take_reached(self) -> list[Path]:
        paths = [path for path in self.reached if path not in self.taken]
        self.taken.update(paths)
        self.reached.clear()
        return paths

    def _reach(self, names: dict[str, list[Path]], name: str) -> None:
        self.reached.update(dict.fromkeys(names.pop(name, ())))

    def _reach_from_root(self, parts: Sequence[str]) -> None:
        self._reach(self.from_root, "/".join(parts))
        if self.links:
            self._reach(self.from_root, "/".join(self._without_links(parts)))

    def _without_links(self, parts: Sequence[str]) -> list[str]:
        remaining = list(reversed(parts))
        resolved: list[str] = []
        followed = 0
        while remaining:
            part = remaining.pop()
            if part == "..":
                del resolved[-1:]
                continue
            resolved.append(part)
            target = self.links.get("/".join(resolved))
            if target is not None and followed < _MAX_LINKS_FOLLOWED:
                followed += 1
                resolved = list(target)
        return resolved

    def add(self, token: str, *folders: tuple[str, ...]) -> None:
        """Follow a path as seen from each folder, and from its first test or CI folder on."""
        whole = [part for part in re.split(r"[/\\]+", token.lower()) if part and part != "."]
        if not whole:
            return
        if self.links and len(whole) > _MAX_PATH_PARTS:
            # Following links through a path this long is not worth the work.
            self.is_unclear = True
            return
        self._reach(self.launchers, whole[-1])
        for parts in ([*whole[:-1], _without_suffix(whole[-1])], whole):
            for folder in folders:
                # No indexed file is deeper than this limit, so a longer path leads nowhere.
                resolved = _lexical((*folder, *parts))[: _MAX_PATH_PARTS + 1]
                if resolved != list(folder):
                    self._reach_from_root(resolved)
                if self.links and ".." in parts:
                    # A shell and Python go up from the folder a link leads to, not from the link.
                    self._reach(self.from_root, "/".join(self._without_links((*folder, *parts))))
            self._add_anywhere(_lexical(parts))

    def add_pattern(self, pattern: str, folder: tuple[str, ...]) -> None:
        """Follow the fixed part of a relative wildcard pattern, which can be the folder of the file itself."""
        fixed = pattern.lower().partition("*")[0].rpartition("/")[0]
        resolved = _lexical((*folder, *(part for part in fixed.split("/") if part and part != ".")))
        if resolved:
            self._reach_from_root(resolved[: _MAX_PATH_PARTS + 1])
        else:
            self.is_unclear = True

    def _add_anywhere(self, parts: list[str]) -> None:
        start = next((index for index, part in enumerate(parts) if _starts_development_path(part)), None)
        if start is None:
            return
        parts = parts[start : start + _MAX_PATH_PARTS + 1]
        self._reach(self.anywhere, "/".join(parts))
        for link, target in self.links.items():
            for end in range(1, len(parts) + 1):
                if f"/{link}".endswith("/" + "/".join(parts[:end])):
                    self._reach_from_root((*target, *parts[end:]))

    def is_full(self) -> bool:
        return (
            self.is_unclear
            or len(self.commands) > _MAX_REFERENCES
            or sum(len(scripts) for _, scripts in self.scripts) > _MAX_SCRIPTS
        )

    def follow_scripts(self) -> None:
        """Read the package scripts that run on install, on start or by name, and those they call."""
        followed = True
        while followed and not self.is_full():
            followed = False
            prefixes = tuple({command.partition("*")[0] for command in self.commands if re.match(r"\w.*\*", command)})
            for folder, scripts in self.scripts:
                for name in list(scripts):
                    if name in _INSTALL_SCRIPTS or name in self.commands or name.startswith(prefixes):
                        followed = True
                        self.commands |= {f"pre{name}", f"post{name}"}
                        _collect_command(scripts.pop(name), folder, self)


def _lexical(parts: Iterable[str]) -> list[str]:
    resolved: list[str] = []
    for part in parts:
        if part == "..":
            del resolved[-1:]
        else:
            resolved.append(part)
    return resolved


@lru_cache(maxsize=4096)
def _starts_development_path(part: str) -> bool:
    return _is_development_dir(part) or is_test_surface(Path(f"{part}.js"))


def _is_development_dir(name: str) -> bool:
    return name.lower() in _PROJECT_TOOLING_DIRS or is_test_surface(Path(name, "_"))


def _without_suffix(path: str) -> str:
    return _SOURCE_SUFFIX.sub("", path)


def _read(path: Path, boundary: Path) -> str | None:
    try:
        return read_text_file_within_root(
            boundary, path.resolve(strict=True), max_bytes=_MAX_READ_BYTES, errors="ignore"
        )
    except (OSError, RuntimeError, ValueError):
        return None


def _collect(path: Path, content: str, root: Path, found: _References, *, is_config: bool, is_launcher: bool) -> None:
    """Record what a file names."""
    folder = _folder_name(root, path)
    suffix = path.suffix.lower()
    if is_launcher:
        _collect_command(_PY_COMMENT_LINE.sub("", content), folder, found)
        return
    if suffix == ".json":
        content = _loaded_json(path.name, content, folder, found, is_config=is_config)
    elif suffix == ".py":
        content = _PY_COMMENT_LINE.sub("", content)
    else:
        content = _JS_COMMENT_LINE.sub("", content)

    if is_config:
        _collect_command(content, folder, found)
    else:
        for arguments in _PACKAGE_RUN.findall(content):
            found.commands.update(_WORD.findall(arguments))
    _collect_paths(content, folder, found)
    if suffix != ".json":
        for quoted in _QUOTED:
            for text in set(quoted.findall(content)):
                if "*" in text and text.startswith(("./", "../")):
                    found.add_pattern(text, folder)
        computed = _COMPUTED_PYTHON_LOAD if suffix == ".py" else _COMPUTED_SCRIPT_LOAD
        found.is_unclear = found.is_unclear or computed.search(content) is not None
        for name in set(_ASSIGNED_NAME.findall(content)):
            found.add(name)
    for name in set((_BARE_NAME if suffix == ".json" else _JOINED_NAME).findall(content)):
        found.add(name)
    if suffix == ".py":
        for module, names in set(_PYTHON_FROM.findall(content)):
            if len(module) > _MAX_PATH_LENGTH:
                continue
            _add_module(found, folder, module)
            for name in set(re.findall(r"\w+", names)):
                _add_module(found, folder, f"{module}.{name}" if module.strip(".") else f"{module}{name}")
        for modules in _PYTHON_IMPORT.findall(content):
            for module in set(re.findall(r"[\w.]+", modules)):
                _add_module(found, folder, module)


def _collect_paths(content: str, folder: tuple[str, ...], found: _References) -> None:
    content = _SHELL_VARIABLE.sub("", content)
    tokens: set[str] = set()
    for match in _PATH_TOKEN.finditer(content):
        tokens.add(match[0])
        if _NAME_CONTINUES.match(content, match.end()):
            tokens.add(match[0][: max(match[0].rfind("/"), match[0].rfind("\\")) + 1])
    for quoted in _QUOTED:
        tokens.update(quoted.findall(content))
    for token in tokens:
        if "/" in token or "\\" in token or _SOURCE_SUFFIX.search(token):
            found.add(token, folder, ())
    for token in set(_DOTTED_NAME.findall(content)):
        found.add(token, folder, ())
        found.add(token.replace(".", "/"), folder, ())
    for name in set(_ENTERED_FOLDER.findall(content)):
        found.add(name, folder, ())


def _collect_command(content: str, folder: tuple[str, ...], found: _References) -> None:
    """Record the files and package scripts that a command line or shell script runs."""
    found.commands.update(_WORD.findall(content))
    _collect_paths(f" {content} ", folder, found)
    for word in set(_SHELL_WORD.findall(content)):
        if "/" in word or _SOURCE_SUFFIX.search(word):
            found.add(re.sub(r"\\(.)", r"\1", word), folder, ())
    for name in set(_RUN_FILE.findall(content)):
        found.add(name, folder, ())


def _add_module(found: _References, folder: tuple[str, ...], module: str) -> None:
    name = module.lstrip(".")
    levels = len(module) - len(name)
    if name:
        base = folder[: max(len(folder) - levels + 1, 0)] if levels else folder
        found.add(name.replace(".", "/"), base, ())


def _loaded_json(name: str, content: str, folder: tuple[str, ...], found: _References, *, is_config: bool) -> str:
    """Return the part of a JSON file that can lead to code, with escapes such as ``\\u0074`` decoded."""
    compiler = _COMPILER_JSON.match(name) is not None
    if not is_config and _DEVELOPMENT_JSON.match(name):
        return ""
    try:
        value = json.loads(_TRAILING_COMMA.sub("", _JS_COMMENT_LINE.sub("", content)) if compiler else content)
    except (ValueError, RecursionError):
        return content
    if not is_config and compiler:
        # The folders a compiler reads are not run. Imports resolve through its base config, base folder and aliases.
        extends = value.get("extends") if isinstance(value, dict) else None
        for base in extends if isinstance(extends, list) else [extends]:
            if isinstance(base, str):
                found.add(base, folder, ())
        options = value.get("compilerOptions") if isinstance(value, dict) else None
        value = _import_aliases(options, folder, found) if isinstance(options, dict) else None
    elif not is_config and name == "package.json":
        value = _package_entries(value, folder, found) if isinstance(value, dict) else None
    return json.dumps(value, ensure_ascii=False)


def _import_aliases(options: Mapping[str, object], folder: tuple[str, ...], found: _References) -> object:
    aliases, base = options.get("paths"), options.get("baseUrl")
    if isinstance(base, str):
        found.add(base, folder)
        for targets in aliases.values() if isinstance(aliases, dict) else ():
            for target in targets if isinstance(targets, list) else ():
                if isinstance(target, str):
                    found.add(f"{base}/{target.partition('*')[0]}", folder)
    return aliases


def _package_entries(package: Mapping[str, object], folder: tuple[str, ...], found: _References) -> dict[str, object]:
    scripts = package.get("scripts")
    if isinstance(scripts, dict):
        found.scripts.append((folder, {name: body for name, body in scripts.items() if isinstance(body, str)}))
    entries = {key: package[key] for key in _PACKAGE_ENTRIES if key in package}
    directories = package.get("directories")
    if isinstance(directories, dict):
        programs = directories.get("bin")
        if isinstance(programs, str):
            found.add(programs, folder, ())
    for key in _DEPENDENCY_KEYS:
        dependencies = package.get(key)
        for name, value in dependencies.items() if isinstance(dependencies, dict) else ():
            # A workspace package is found by name.
            for location in found.packages.pop(name, ()):
                found.add("/".join(location), ())
            if isinstance(value, str) and value.startswith(_LOCAL_DEPENDENCY):
                found.add(value.partition(":")[2], folder, ())
    return entries
