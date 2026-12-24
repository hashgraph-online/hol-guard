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

    def ended(self, exit_code: int) -> int:
        """What the shell's `$?` reads after the run: a chain's own status."""
        if self.kind == "pipe":
            return self.pipe_status[-1] if self.pipe_status else 0
        if self.kind in {"head", "tail"}:
            return 0
        return exit_code

    def status_line(self, exit_code: int) -> str | None:
        """The report's output, or `None` when the shell would run no echo.

        The labels and the shape behind them are decided natively, in
        `guard-command`'s peel and `guard-runtime`'s `bounded`. This picks the
        arm for the status the plan already describes and writes the line, and
        has to print what `bounded` prints for the same plan;
        `tests/test_guard_contained_wrapper.py` is what holds the two to the
        same answers.
        """
        ended = self.ended(exit_code)
        if self.status_label is not None:
            # `${PIPESTATUS[0]}` names the first stage of the pipeline, which
            # is the core, not the status the filters behind it left.
            return f"{self.status_label}{exit_code if self.status_from_core else ended}\n"
        label = self.success_label if ended == 0 else self.failure_label
        return None if label is None else f"{label}\n"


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


def nested_project_root(command: str, *, workspace: Path, home: Path | None) -> Path | None:
    """The project inside the workspace that `command` enters, when native authority roots its run there.

    An unreachable runtime raises: the receipt was given for that project, so
    the run may not fall back to the session folder.
    """
    return _root(_answer(command, workspace=workspace, cwd=None, home=home), "nested_project")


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


def peels_contained_wrapper(command: str, *, workspace: Path, home: Path | None = None) -> bool:
    """Whether native authority peels `command` run from `workspace`.

    A refused or unanswerable shape counts as not peeled, so the caller keeps
    running the text whole in the sandbox native authority chose for it.
    """
    try:
        return peel_contained_wrapper(command, workspace=workspace, home=home, cwd=workspace) is not None
    except (OSError, RuntimeError, ValueError):
        return False


def peel_contained_wrapper(
    command: str, *, workspace: Path, home: Path | None = None, cwd: Path | None = None
) -> tuple[str, Path, OutputFilter | None] | None:
    """Return the core command, its directory, and output filter, or None when nothing is wrapped.

    A cd target must lie in the workspace or, given `home`, in a sibling
    repository (see `sibling_project_root`). A relative target is accepted only
    when it names a sibling repository's root from `cwd`, such as a linked
    worktree beside the checkout, when it climbs with `..` from `cwd` into a
    repository outside the workspace and resolves to the directory it spells,
    or, on Windows, a workspace directory joined by `&&`; after a cd into a
    sibling root, the core may be an `&&` list of
    plain commands, each optionally bounded by one `| head -N` or `| tail -N`,
    which is re-authorized there. Only a cd into a sibling
    repository may end in `;` or carry `2>/dev/null`: the directory is resolved
    by native authority and nothing is peeled when it is gone, so the core
    never falls back to the session directory the way the shell would after a
    failed cd.

    Raises ValueError for a wrapped shape native authority does not peel, which
    the sink answers by running the text whole in the sandbox native authority
    chose for it, and ContainedWrapperPlanUnavailableError when no classifier
    is reachable to ask.
    """
    answer = _answer(command, workspace=workspace, cwd=cwd, home=home)
    refusal = answer.get("refusal")
    if refusal is not None:
        raise ValueError(str(refusal))
    plan = answer.get("plan")
    if plan is None:
        return None
    if not isinstance(plan, Mapping):
        raise ValueError("unsupported wrapper shape")
    return str(plan["core"]), Path(str(plan["directory"])), _output_filter(plan.get("output"))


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
