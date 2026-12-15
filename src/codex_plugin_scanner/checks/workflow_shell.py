"""Find source ranges for GitHub Actions steps with a known POSIX shell."""

import re
from bisect import bisect_right
from dataclasses import dataclass
from pathlib import Path

import yaml
from yaml.events import AliasEvent
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

_POSIX_RUNNER = re.compile(r"(?:ubuntu-(?:latest|[0-9]+\.[0-9]+(?:-arm)?)|macos-(?:latest|[0-9]+(?:-intel)?))")


class _WorkflowLoader(yaml.BaseLoader):
    def compose_node(self, parent: Node | None, index: int) -> Node | None:
        if self.check_event(AliasEvent):
            raise yaml.YAMLError("Workflow aliases cannot establish a shell source range")
        return super().compose_node(parent, index)


def _fields(node: Node | None) -> dict[str, Node]:
    if node is None:
        return {}
    if not isinstance(node, MappingNode):
        raise yaml.YAMLError("Expected a workflow mapping")
    fields = {}
    for key, value in node.value:
        if not isinstance(key, ScalarNode) or key.value == "<<" or key.value in fields:
            raise yaml.YAMLError("Ambiguous workflow mapping")
        fields[key.value] = value
    return fields


def _default_shell(fields: dict[str, Node]) -> Node | None:
    defaults = _fields(fields.get("defaults"))
    return _fields(defaults.get("run")).get("shell")


@dataclass(frozen=True, slots=True)
class WorkflowShellSource:
    text: str
    script_line_starts: tuple[int, ...]
    file_line_starts: tuple[int, ...]

    def file_offset(self, script_offset: int) -> int:
        line = bisect_right(self.script_line_starts, script_offset) - 1
        return self.file_line_starts[line] + script_offset - self.script_line_starts[line]


def _script_source(content: str, run: ScalarNode) -> WorkflowShellSource | None:
    start, end = run.start_mark.index, run.end_mark.index
    if run.style is None and run.start_mark.line == run.end_mark.line and content[start:end] == run.value:
        return WorkflowShellSource(run.value, (0,), (start,))
    if run.style != "|" or (newline := content.find("\n", start, end)) < 0:
        return None
    script_offset = 0
    file_offset = newline + 1
    script_starts = []
    file_starts = []
    script_lines = run.value.split("\n")
    file_lines = content[file_offset:end].split("\n")
    if len(script_lines) > len(file_lines):
        return None
    for script_line, file_line in zip(script_lines, file_lines, strict=False):
        raw_line = file_line.removesuffix("\r")
        indent = len(raw_line) - len(script_line)
        if indent < 0 or raw_line[:indent].strip(" ") or raw_line[indent:] != script_line:
            return None
        script_starts.append(script_offset)
        file_starts.append(file_offset + indent)
        script_offset += len(script_line) + 1
        file_offset += len(file_line) + 1
    return WorkflowShellSource(run.value, tuple(script_starts), tuple(file_starts))


def workflow_shell_sources(path: Path, content: str) -> tuple[WorkflowShellSource, ...]:
    """Decode unambiguous POSIX run blocks and keep offsets in the original file."""
    if len(path.parts) != 3 or path.parts[:2] != (".github", "workflows") or path.suffix not in {".yml", ".yaml"}:
        return ()
    if len(content) > 1_048_576 or '="$' not in content:
        return ()
    try:
        root = _fields(yaml.compose(content, Loader=_WorkflowLoader))
        workflow_shell = _default_shell(root)
        sources = []
        for node in _fields(root.get("jobs")).values():
            job = _fields(node)
            steps = job.get("steps")
            if not isinstance(steps, SequenceNode):
                continue
            runner = job.get("runs-on")
            posix_runner = isinstance(runner, ScalarNode) and _POSIX_RUNNER.fullmatch(runner.value) is not None
            default_shell = _default_shell(job) or workflow_shell
            for step_node in steps.value:
                step = _fields(step_node)
                shell = step.get("shell", default_shell)
                posix_shell = (
                    posix_runner if shell is None else isinstance(shell, ScalarNode) and shell.value in {"bash", "sh"}
                )
                run = step.get("run")
                if posix_shell and isinstance(run, ScalarNode) and (source := _script_source(content, run)) is not None:
                    sources.append(source)
    except (RecursionError, yaml.YAMLError):
        return ()
    return tuple(sorted(sources, key=lambda source: source.file_line_starts[0]))
