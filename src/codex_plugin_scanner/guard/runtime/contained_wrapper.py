"""Carry native authority's peel to the execution sink, and apply its output handling.

The cd prefix, output filter chain and status echo are classified once, by the
pre-tool pass. This module used to peel them a second time from its own lexer,
its own sibling-repository rule and its own filter grammar; that copy could not
read a Windows owner SID, so it accepted checkouts the classifier had refused
and handed the sandbox a core no receipt covered. The questions below are now
asked of the classifier. What stays here is the sink's own work: holding the
answer, and filtering the captured output in process.
"""

from __future__ import annotations

import contextlib
import io
import sys
import time
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TextIO, cast

from ..native_contained_wrapper_plan import (
    ContainedWrapperPlanUnavailableError,
    native_contained_wrapper_plan,
)
from .contained_output_filters import Stage, apply_filters, keep_lines


@dataclass(frozen=True)
class OutputFilter:
    """A trailing `2>&1`, output filter chain or report the run ends with.

    `kind` is "head" or "tail" for one bounded filter, "pipe" for any other
    chain in `stages` (see `contained_output_filters`), else "all".

    The report is `; echo "<label>$?"` in `status_label`, which prints the
    label and the status itself -- the core's own when `status_from_core` says
    the label was written `${PIPESTATUS[0]}` --, or the arms of `; echo <label>`,
    `&& echo <label>`, `|| echo <label>` and `&& echo <label> || echo <label>`
    in `success_label` and `failure_label`, of which the shell reaches the one
    that matches how the run ended.
    """

    kind: str
    count: int
    merge_stderr: bool
    status_label: str | None = None
    status_from_core: bool = False
    success_label: str | None = None
    failure_label: str | None = None
    stages: tuple[Stage, ...] = ()
    pipe_status: list[int] = field(default_factory=list, init=False, compare=False, repr=False)

    def _report(self, exit_code: int) -> tuple[int, str | None, int]:
        from ..native_hook_direct import _DRIVER
        from ..native_stdio import driver_exchange

        facts = {
            "phase": "report",
            "kind": self.kind,
            "exit_code": exit_code,
            "chain": self.pipe_status[-1] if self.pipe_status else None,
            "status_label": self.status_label,
            "status_from_core": self.status_from_core,
            "success_label": self.success_label,
            "failure_label": self.failure_label,
        }
        reply = driver_exchange(_DRIVER, time.monotonic() + 9, {"contained": facts}, lambda _: None)
        if (
            reply
            and type(reply.get("ended")) is int
            and type(reply.get("status")) is int
            and "line" in reply
            and isinstance(reply["line"], (str, type(None)))
        ):
            return reply["ended"], reply["line"], reply["status"]
        # Only render the already-approved plan. A failed formatter cannot
        # undo the child, rerun the pipeline or turn completion into refusal.
        print(f"Guard lost the native report reply after command exit {exit_code}.", file=sys.stderr)
        if self.kind == "pipe":
            ended = self.pipe_status[-1] if self.pipe_status else 0
        elif self.kind in ("head", "tail"):
            ended = 0
        elif self.kind == "all":
            ended = exit_code
        else:
            return 125, None, 125
        if self.status_label is not None:
            return ended, f"{self.status_label}{exit_code if self.status_from_core else ended}\n", 0
        label = self.success_label if ended == 0 else self.failure_label
        return (ended, None, ended) if label is None else (ended, f"{label}\n", 0)

    def ended(self, exit_code: int) -> int:
        return self._report(exit_code)[0]

    def status_line(self, exit_code: int) -> str | None:
        return self._report(exit_code)[1]

    def finish(self, exit_code: int) -> int:
        _, line, status = self._report(exit_code)
        if line is not None:
            sys.stdout.write(line)
            sys.stdout.flush()
        return status


def _answer(
    command: str,
    *,
    workspace: Path,
    cwd: Path | None,
    home: Path | None,
    project_root_query: Path | None = None,
) -> Mapping[str, object]:
    """Ask native authority about one command, or raise when it cannot answer."""
    return native_contained_wrapper_plan(
        command,
        workspace=workspace,
        cwd=cwd,
        home=home,
        project_root_query=project_root_query,
    )


def _root(answer: Mapping[str, object], key: str) -> Path | None:
    value = answer.get(key)
    return Path(value) if isinstance(value, str) and value else None


def _output_filter(encoded: object) -> OutputFilter | None:
    """The sink's output handling, as native authority described it."""
    if encoded is None:
        return None
    if not isinstance(encoded, Mapping):
        raise ValueError("unsupported wrapper shape")
    fields = cast(Mapping[str, object], encoded)
    count = fields["count"]
    stages = fields.get("stages") or ()
    if not isinstance(count, int) or not isinstance(stages, Sequence):
        raise ValueError("unsupported wrapper shape")
    if fields.get("file") is not None:
        # Only the native sink writes a peeled scratch log.
        raise ValueError("unsupported wrapper shape")
    label = fields.get("status_label")
    success = fields.get("success_label")
    failure = fields.get("failure_label")
    return OutputFilter(
        str(fields["kind"]),
        count,
        bool(fields["merge_stderr"]),
        status_label=None if label is None else str(label),
        status_from_core=bool(fields.get("status_from_core")),
        success_label=None if success is None else str(success),
        failure_label=None if failure is None else str(failure),
        stages=tuple(tuple(str(word) for word in _words(stage)) for stage in stages),
    )


def output_filter(encoded: object) -> OutputFilter | None:
    """The output handling native authority described for one step of a list."""
    return _output_filter(encoded)


def _words(stage: object) -> Sequence[object]:
    if not isinstance(stage, Sequence) or isinstance(stage, (str, bytes)):
        raise ValueError("unsupported wrapper shape")
    return stage


def sibling_project_root(directory: Path, *, home: Path | None) -> Path | None:
    """The repository holding a directory outside the hook workspace, as native authority finds it.

    The nearest ancestor with a `.git` entry, strictly below home - or the
    system temporary directory, on POSIX - and owned by this user, which only
    the native runtime can establish on Windows. The sink rebases its approved
    root there, so the run is contained to that repository exactly as it would
    be from a session started in it. An unreachable runtime proves no root.
    """
    if home is None:
        return None
    try:
        answer = _answer(
            "",
            workspace=directory,
            cwd=directory,
            home=home,
            project_root_query=directory,
        )
    except ContainedWrapperPlanUnavailableError:
        return None
    return _root(answer, "project_root")


def anchored_sibling_root(command: str, *, workspace: Path, cwd: Path, home: Path | None) -> Path | None:
    """The sibling repository an absolute script or tool names, as native authority anchors it.

    One plain command whose executed path lies in a repository outside the
    workspace roots the sandbox there, as after `cd <root> &&`. A relative word
    naming a file from `cwd`, the workspace's own repository, or an untrusted
    temporary root keeps None, as does an unreachable runtime.
    """
    try:
        answer = _answer(command, workspace=workspace, cwd=cwd, home=home)
    except ContainedWrapperPlanUnavailableError:
        return None
    return _root(answer, "anchored_sibling_root")


def peel_contained_wrapper(
    command: str, *, workspace: Path, home: Path | None = None, cwd: Path | None = None
) -> str | tuple[str, Path, OutputFilter | None] | None:
    """Decode one native step. A projected command needs a new authorization."""
    from ..native_restricted_pytest import restricted_native

    answer = restricted_native(
        "contained_execution_step",
        {"text": command, "workspace": workspace, "cwd": cwd or workspace, "home": home},
        dict,
    )
    if set(answer) == {"projected"}:
        target = answer["projected"]
        if isinstance(target, str) and target and target != command:
            return target
        raise ValueError("invalid projected command")
    if set(answer) != {"plan", "refusal"} or answer["refusal"] is not None:
        raise ValueError(answer.get("refusal") or "unsupported wrapper shape")
    plan = answer["plan"]
    if plan is None:
        return None
    if not isinstance(plan, dict) or set(plan) != {"core", "directory", "output"}:
        raise ValueError("unsupported wrapper shape")
    core, directory = plan["core"], plan["directory"]
    if not isinstance(core, str) or not core or not isinstance(directory, str) or not Path(directory).is_absolute():
        raise ValueError("invalid wrapped command")
    return core, Path(directory), _output_filter(plan["output"])


def _carries_a_byte_bound(stages: tuple[Stage, ...]) -> bool:
    """Report whether any stage of the chain cuts the output by bytes."""
    return any(len(stage) == 3 and stage[1] == "-c" for stage in stages)


def _write_through(destination: TextIO, text: str, encoding: str) -> None:
    """Write the filtered text as the bytes the pipeline would have produced.

    Every stage of a chain can put a lone surrogate in the text: `keep_bytes`
    carries a partial character through as one, and a matcher stage decodes
    its own output with `surrogateescape`. A text stream encodes with
    `errors="strict"`, so writing a surrogate there raises and loses every
    byte the core produced. The underlying binary buffer takes the encoded
    bytes instead, with `surrogateescape` putting each escaped byte back as
    itself; a stream without a buffer (a test capture, a `StringIO`) still
    takes the text.
    """
    buffer = getattr(destination, "buffer", None)
    if buffer is None:
        destination.write(text)
        destination.flush()
        return
    destination.flush()
    buffer.write(text.encode(encoding, "surrogateescape"))
    buffer.flush()


@contextlib.contextmanager
def bounded_output(output: OutputFilter | None) -> Iterator[None]:
    """Apply the output filters to the contained core's captured output.

    A bare `2>&1` is one file descriptor in the sandbox, so this wrapper does
    not buffer that full stream. Head and tail keep only the requested lines
    in-process; a grep stage runs the system grep on the captured text alone,
    with arguments that name no file (see `contained_output_filters`).
    """
    if output is None or (output.kind == "all" and not output.merge_stderr):
        yield
        return
    if output.kind == "all":
        with contextlib.redirect_stderr(sys.stdout):
            yield
        return
    destination = sys.stdout
    captured = io.StringIO()
    errors = contextlib.redirect_stderr(captured) if output.merge_stderr else contextlib.nullcontext()
    try:
        with contextlib.redirect_stdout(captured), errors:
            yield
    finally:
        if output.kind == "pipe":
            text, diagnostics, status = apply_filters(captured.getvalue(), output.stages)
            output.pipe_status.append(status)
            if diagnostics:
                sys.stderr.write(diagnostics)
                sys.stderr.flush()
            # A byte bound cut UTF-8 bytes, so its text goes back out as the
            # same bytes. Every other chain keeps the stream's own encoding,
            # which is what the core's writes would have been encoded as.
            encoding = "utf-8" if _carries_a_byte_bound(output.stages) else (destination.encoding or "utf-8")
            _write_through(destination, text, encoding)
        else:
            text = "".join(keep_lines(captured.getvalue().splitlines(keepends=True), output.kind, output.count))
            # A line bound cuts between characters, so this text keeps the
            # stream's own encoding rather than being re-encoded as UTF-8. A
            # host step's bytes that are not UTF-8 arrive escaped and go back
            # out as themselves.
            _write_through(destination, text, destination.encoding or "utf-8")


def runs_from_workspace(tool_input: Mapping[str, object], workspace: Path) -> bool:
    """Whether the call starts in the workspace: no `cwd` argument, or that root."""
    directory = tool_input.get("cwd")
    if directory is None:
        return True
    try:
        return Path(str(directory)).resolve(strict=True) == workspace.resolve(strict=True)
    except OSError:
        return False
