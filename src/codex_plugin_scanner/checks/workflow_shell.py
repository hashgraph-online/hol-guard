"""Find source ranges for GitHub Actions steps with a known POSIX shell."""

import re
from pathlib import Path

import yaml
from yaml.events import AliasEvent
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

_POSIX_RUNNER = re.compile(r"(?:ubuntu-(?:latest|[0-9]+\.[0-9]+(?:-arm)?)|macos-(?:latest|[0-9]+(?:-intel)?))")


class _WorkflowLoader(yaml.BaseLoader):
    def compose_node(self, parent: Node | None, index: Node | int | None) -> Node:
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


def _run_range(content: str, run: ScalarNode) -> tuple[int, int] | None:
    start, end = run.start_mark.index, run.end_mark.index
    if run.style == "|":
        newline = content.find("\n", start, end)
        return (newline + 1, end) if newline >= 0 else None
    if run.style is None and run.start_mark.line == run.end_mark.line:
        return start, end
    return None


def workflow_shell_ranges(path: Path, content: str) -> tuple[tuple[int, int], ...]:
    """Keep only unambiguous run blocks whose source offsets match shell text."""
    if len(path.parts) != 3 or path.parts[:2] != (".github", "workflows") or path.suffix not in {".yml", ".yaml"}:
        return ()
    if len(content) > 1_048_576 or '="$' not in content:
        return ()
    try:
        root = _fields(yaml.compose(content, Loader=_WorkflowLoader))
        workflow_shell = _default_shell(root)
        ranges = []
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
                if posix_shell and isinstance(run, ScalarNode) and (span := _run_range(content, run)) is not None:
                    ranges.append(span)
    except (RecursionError, yaml.YAMLError):
        return ()
    return tuple(sorted(ranges))
