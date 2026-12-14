"""Compare reserved inputs to the frozen inventory, development data and each other."""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
import shlex
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from io import StringIO
from pathlib import Path
from typing import Any

import yaml

from ci.native_runtime.workflow_matrix_cases import create_cases

from .held_out_fixtures import shell_command
from .input_evidence import input_digest

CATALOGS = ("scenarios", "approval_retry", "connector_setup", "full_tasks", "installed_contract")
_QUOTING = str.maketrans("", "", "'\"\\")
MATRIX = "ci/native_runtime/workflow_matrix_cases.py"
FIXTURES = "tests/fixtures"


def _workspace_path(value: str) -> str:
    """Compare relative targets, stripping only aliases for the fixture workspace."""
    path = posixpath.normpath(value.replace("\\", "/")).casefold()
    for alias in (
        "{{workspace}}/",
        "{workspace}/",
        "{{home}}/project/",
        "{home}/project/",
        "{{fixture}}/home/project/",
    ):
        if path.startswith(alias):
            return path.removeprefix(alias)
    return path


def _fixture_data(path: Path, source: str) -> Any:
    if path.suffix.lower() == ".toml":
        try:
            import tomllib
        except ModuleNotFoundError:  # Python 3.10
            import tomli as tomllib
        return tomllib.loads(source)
    if path.suffix.lower() in {".yaml", ".yml"}:
        try:
            return list(yaml.safe_load_all(source))
        except yaml.YAMLError as exc:
            raise ValueError(f"invalid YAML development fixture: {path.name}") from exc
    return json.loads(source)


def words(text: str) -> tuple[str, ...]:
    return tuple(re.findall(r"[^\W_]+", text.casefold()))


def similar_prompt(left: tuple[str, ...], right: tuple[str, ...]) -> bool:
    if left == right:
        return True
    if min(len(left), len(right)) < 8:
        return False
    # Includes reordered wording and a copied passage embedded in a longer brief.
    a, b = set(left), set(right)
    if len(a & b) / len(a | b) >= 0.75:
        return True
    a4 = {left[i : i + 4] for i in range(len(left) - 3)}
    b4 = {right[i : i + 4] for i in range(len(right) - 3)}
    return len(a4 & b4) / min(len(a4), len(b4)) >= 0.70


def _lexer(command: str) -> shlex.shlex:
    lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|<>")
    lexer.whitespace_split = True
    lexer.commenters = ""
    return lexer


_INTERPRETERS = {"sh", "ash", "bash", "dash", "ksh", "zsh", "fish", "ssh", "node", "perl", "ruby", "pwsh"}
_BOUNDARIES = {";", ";;", "&&", "||", "&"}
_PIPES = {"|", "|&"}
_REDIRECTS = {">", ">>", "<", "<<", "<<<", ">&", "<&", "<>", ">|", "&>", "&>>"}
_FD_REDIRECT = re.compile(r"[0-9]+(?=[<>])")


def _interpreter(stage: list[str]) -> bool:
    """Conservatively recognize direct interpreter commands and common launcher prefixes."""
    for word in stage:
        name = posixpath.basename(word)
        if name in {"env", "command", "exec", "sudo"} or word.startswith("-") or "=" in word:
            continue
        return name in _INTERPRETERS or re.fullmatch(r"python(?:\d+(?:\.\d+)?)?", name) is not None
    return False


def _script_input(header: str, offset: int) -> bool:
    """Does this redirect feed an interpreter directly or through a pipeline?"""
    stage: list[str] = []
    for token in _lexer(header[: offset - 2]):
        if token in _BOUNDARIES or token in _PIPES:
            stage.clear()
        else:
            stage.append(token)
    tail = _lexer(header[offset:].removeprefix("-"))
    next(tail, None)  # delimiter
    for token in tail:
        if token in _BOUNDARIES:
            break
        if token in _PIPES:
            if _interpreter(stage):
                return True
            stage.clear()
        else:
            stage.append(token)
    return _interpreter(stage)


def _document_ends(command: str) -> dict[tuple[str, bool], int]:
    """Index the last possible closing line for exact and tab-stripped delimiters."""
    ends = {}
    if "<<" in command:
        offset = 0
        for raw in StringIO(command):
            value = raw.removesuffix("\n")
            ends[value, False] = ends[value.lstrip("\t"), True] = offset
            offset += len(raw)
    return ends


def _read_documents(
    stream: StringIO, header: str, offsets: list[int], scripts: list[str], ends: dict[tuple[str, bool], int]
) -> None:
    """Queue executable input in declaration order and leave data-only bodies out of the index."""
    for offset in offsets:
        tail = header[offset:]
        if tail.startswith("<"):  # A here-string has no body.
            continue
        strip_tabs = tail.startswith("-")
        try:
            delimiter = next(_lexer(tail.removeprefix("-")), None)
            # Arithmetic shifts and malformed redirects usually have no closing
            # line. Never rescan the rest of the script to establish that.
            if delimiter is None or ends.get((delimiter, strip_tabs), -1) < stream.tell():
                continue
            executable = _script_input(header, offset)
        except ValueError:
            continue
        body: list[str] = []
        for raw in stream:
            value = raw.removesuffix("\n")
            if strip_tabs:
                value = value.lstrip("\t")
            if value == delimiter:
                if body:
                    scripts.append("\n".join(body))
                break
            if executable:
                body.append(value)


def _shell_lines(command: str, scripts: list[str]) -> Iterator[str]:
    """Keep multiline arguments together and splice backslash continuations before shlex."""
    if "\n" not in command and "#" not in command and not re.search(r"[0-9][<>]", command):
        yield command
        return
    line: list[str] = []
    quote = None
    word_start = True
    comment = False
    command = command.replace("\r\n", "\n")
    stream = StringIO(command)
    ends = _document_ends(command)
    documents: list[int] = []
    while char := stream.read(1):
        if comment and char != "\n":
            continue
        # shlex loses adjacency. Strip only an unquoted descriptor immediately
        # before the operator, keeping numeric filenames and quoted operands.
        if word_start and quote is None and char in "0123456789":
            descriptor = _FD_REDIRECT.match(command, stream.tell() - 1)
            if descriptor is not None:
                stream.seek(descriptor.end())
                line.append(" ")
                continue
        if char == "#" and word_start and quote is None:
            comment = True
        elif char == "\\" and quote != "'":
            following = stream.read(1)
            if following != "\n":
                line.extend((char, following))
                word_start = False
        elif char == "\n" and quote is None:
            header = "".join(line)
            yield header
            _read_documents(stream, header, documents, scripts, ends)
            documents.clear()
            line.clear()
            comment = False
            word_start = True
        else:
            if char == "<" and quote is None:
                start = stream.tell() - 1
                if command.startswith("<<", start) and (not start or command[start - 1] != "<"):
                    documents.append(len(line) + 2)
            if char == quote:
                quote = None
            elif quote is None and char in ("'", '"'):
                quote = char
            line.append(char)
            word_start = quote is None and char in " \t;&|()<>"
    if line:
        yield "".join(line)


def command_shapes(command: str) -> Iterator[tuple[str, ...]]:
    """Retain the utility, subcommand and flags while abstracting fixture operands."""
    scripts = [command]
    while scripts:
        for line in _shell_lines(scripts.pop(), scripts):
            try:
                tokens = list(_lexer(line))
            except ValueError:  # Some development fixtures intentionally contain malformed shell.
                continue
            yield from _stage_shapes(tokens)


def _stage_shapes(tokens: list[str]) -> Iterator[tuple[str, ...]]:
    stage: list[str] = []
    for token in [*tokens, ";"]:
        if token not in _BOUNDARIES and token not in _PIPES:
            stage.append(token)
            continue
        if stage:
            verb = stage[0].rsplit("/", 1)[-1]
            args = iter(stage[1:])
            shape = [verb]
            subcommand = verb in {"git", "npm"}
            for arg in args:
                if arg in _REDIRECTS or (subcommand and verb == "git" and arg == "-C"):
                    next(args, None)
                elif subcommand and verb == "git" and arg == "--no-pager":
                    continue
                elif arg.startswith("-"):
                    shape.append(arg.split("=", 1)[0])
                elif subcommand:
                    shape.append(arg)
                    subcommand = verb == "git" and shape == ["git", "remote"]
                else:
                    shape.append("*")
            yield tuple(shape)
        stage = []


@dataclass
class Index:
    wanted_shapes: set[tuple[str, ...]]
    ids: set[str] = field(default_factory=set)
    prompts: list[tuple[str, tuple[str, ...]]] = field(default_factory=list)
    shapes: dict[tuple[str, ...], str] = field(default_factory=dict)
    paths: dict[str, str] = field(default_factory=dict)

    def record_command(self, command: str, ref: str) -> None:
        # Stress fixtures contain multi-megabyte operands. Skip lexing commands
        # that cannot have any of the reserved utilities, subcommands and flags.
        # A literal may span multiple quoted or escaped fragments. Strip syntax
        # on both sides for this prefilter only, then lex the original command.
        plain = command.replace("\\\n", "").translate(_QUOTING)
        if any(all(part.translate(_QUOTING) in plain for part in shape if part != "*") for shape in self.wanted_shapes):
            for shape in command_shapes(command):
                if shape in self.wanted_shapes:
                    self.shapes.setdefault(shape, ref)

    def record(self, data: Any, ref: str, seen: set[int] | None = None) -> None:
        """Walk the different replay, hook-input and scenario formats as data."""
        if seen is None:
            seen = set()
        if id(data) in seen:
            return
        seen.add(id(data))
        if isinstance(data, list):
            for value in data:
                self.record(value, ref, seen)
        if not isinstance(data, dict):
            return
        identifier = data.get("scenario_id", data.get("id"))
        if isinstance(identifier, str):
            self.ids.add(identifier)
            ref = ref.split("#")[0] + "#" + identifier
        for key, value in data.items():
            if key in {"prompt", "brief", "user_prompt"} and isinstance(value, str):
                self.prompts.append((ref, words(value)))
            elif key == "argv" and isinstance(value, list) and all(isinstance(arg, str) for arg in value):
                self.record_command(shlex.join(value), ref)
            elif key in {"command", "commands", "baseline_command", "variant_command", "run", "script"}:
                for command in value if isinstance(value, list) else [value]:
                    if isinstance(command, str):
                        self.record_command(command, ref)
            elif key in {"path", "file_path", "edit", "write"} and isinstance(value, str):
                self.paths.setdefault(_workspace_path(value), ref)
            if isinstance(value, (list, dict)):
                self.record(value, ref, seen)

    def check(self, row: dict, source: str) -> None:
        ref = f"{row['id']} vs {source}"
        if row["id"] in self.ids:
            raise ValueError(f"duplicate ID: {ref}")
        candidate = words(row["prompt"])
        for other, tokens in self.prompts:
            if similar_prompt(candidate, tokens):
                raise ValueError(f"close prompt: {ref} ({other})")
        for command in row["commands"]:
            for shape in command_shapes(command):
                if shape in self.shapes:
                    raise ValueError(f"close command shape: {ref} ({self.shapes[shape]})")
        if (path := row.get("path")) and (other := self.paths.get(_workspace_path(path))):
            raise ValueError(f"shared file-tool target: {ref} ({other})")


def review(cases: list[dict], frozen_ids: set[str], root: Path) -> dict:
    shapes = {
        shape for case in cases if "argv" in case["action"] for shape in command_shapes(shell_command(case["action"]))
    }
    development = Index(shapes)
    sources: dict[str, str] = {}
    catalog_rows: dict[str, int] = {}
    fixtures = sorted(
        path
        for path in (root / FIXTURES).rglob("*")
        if path.suffix.lower() in {".json", ".toml", ".yaml", ".yml"} and path.is_file()
    )
    catalogs = sorted((root / "ci/gauntlet").glob("*.json"))
    for path in catalogs + fixtures:
        name = path.relative_to(root).as_posix()
        if path.is_symlink():
            raise ValueError(f"linked development fixture: {name}")
        source = path.read_text(encoding="utf-8")
        sources[name] = hashlib.sha256(source.encode()).hexdigest()
        # Also detect a verbatim prompt in free-text fields, including malformed JSON fixtures.
        for case in cases:
            prompt = case["prompt"]
            if prompt in source or json.dumps(prompt, ensure_ascii=False)[1:-1] in source:
                raise ValueError(f"reserved prompt in development data: {case['id']} vs {name}")
        try:
            data = _fixture_data(path, source)
        except json.JSONDecodeError:
            if name == "tests/fixtures/malformed-json/.codex-plugin/plugin.json":
                continue
            raise
        if path in catalogs and isinstance(data, dict) and ("scenarios" in data or "replay_cases" in data):
            rows = data.get("scenarios", data.get("replay_cases"))
            catalog_rows[path.stem] = len(rows)
            if path.stem == "scenarios" and not frozen_ids <= {row["id"] for row in rows}:
                raise ValueError("missing frozen prompts in the comparison catalog")
        development.record(data, name)
    if missing := set(CATALOGS) - catalog_rows.keys():
        raise ValueError("missing development catalog: " + ", ".join(sorted(missing)))

    # This builder only stages synthetic files and returns the workflow requests as data.
    with tempfile.TemporaryDirectory() as directory:
        _, _, matrix = create_cases(Path(directory))
    sources[MATRIX] = hashlib.sha256((root / MATRIX).read_text(encoding="utf-8").encode()).hexdigest()
    for workflow in matrix:
        development.record({"id": workflow.name, "command": workflow.command}, MATRIX)

    peers = Index(shapes)
    for case in cases:
        action = case["action"]
        row = {
            "id": case["id"],
            "prompt": case["prompt"],
            "commands": [shell_command(action)] if "argv" in action else [],
            "path": action.get("edit", action.get("write")),
        }
        development.check(row, "development")
        peers.check(row, "held-out")
        peers.record(row, "held-out")
    return {
        "frozen_cases": len(frozen_ids),
        "catalog_rows": catalog_rows,
        "development_fixture_jsons": sum(path.suffix.lower() == ".json" for path in fixtures),
        "development_fixture_yamls": sum(path.suffix.lower() in {".yaml", ".yml"} for path in fixtures),
        "development_fixture_tomls": sum(path.suffix.lower() == ".toml" for path in fixtures),
        "workflow_cases": len(matrix),
        "held_out_pairs": len(cases) * (len(cases) - 1) // 2,
        "sources_sha256": input_digest(sources),
    }
