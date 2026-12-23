"""Running the output filters native authority classified after a contained core.

`contained_output_filters.rs` decides which chain of `| head`, `| tail` and
text-filter stages a contained command may carry: at most three, each reading
only standard input, with no file operand, pattern file, recursion or other
output, so a stage can only reshape the text it is given. That grammar lives
there alone. This module carries out the chain it chose.

On a matching runtime a complete chain of exactly one matcher and any head/tail
stages runs natively. Pure head/tail chains keep the always-available host cuts.
Older runtimes, multiple matchers (whose combined reply can exceed the one-stage
bound), and too-large captures take compatibility before selection. In that
compatibility path, head and tail run in-process, bounded by lines
(`head`, `N`) or by bytes
(`head`, `-c`, `N`). Every other stage is the native runtime's: it runs the
installed binary, located by ownership rather than by the caller's `PATH`,
with an environment it builds, on the text the core already produced.
"""

from __future__ import annotations

import base64
import binascii
import re

_MATCH_FEATURE = "native-contained-output-match-v1"
_MATCH_COMMAND = "contained-output-match"
_MATCH_SCHEMA = "contained-output-match.v1"
_CHAIN_FEATURE = "native-contained-output-chain-v1"
_CHAIN_SCHEMA = "contained-output-chain.v1"
_CHAIN_MATCHERS = frozenset({"grep", "egrep", "fgrep", "rg", "cut", "wc", "cat", "sort", "uniq", "tr", "sed"})
# The runtime's own matcher deadline is 60 seconds; this leaves it room to
# answer before the call gives up.
_MATCH_TIMEOUT_SECONDS = 70.0
# The runtime refuses requests over 192 MiB and the input travels as base64,
# a third larger, so a capture past this bound is refused here instead.
_MATCH_INPUT_LIMIT = 128 * 1024 * 1024
# The one-shot command's own request cap is larger, but its enclosing
# hook-launch request line is capped at 16 MiB.
_CHAIN_REQUEST_LIMIT = 16 * 1024 * 1024
# A string assembled from separate writes can contain adjacent surrogateescaped
# bytes that together encode a valid scalar. Only those strings need the
# exact UTF-8 roundtrip check before line cuts run over their byte encoding.
_RECOMBINING_BYTES = re.compile(r"[\udcc2-\udcf4][\udc80-\udcbf]")
# A matcher's output can outgrow its input (`-n` prefixes every line), so the
# answer gets more room than the request.
_MATCH_OUTPUT_LIMIT = 384 * 1024 * 1024

Stage = tuple[str, ...]


def keep_lines(lines: list[str], kind: str, count: int) -> list[str]:
    if kind == "head":
        return lines[:count]
    # `max(0, ...)` rather than a bare negative start: a count larger than the
    # text keeps all of it, the way `tail -n` does, instead of counting back
    # from the end and dropping the first lines.
    return lines[max(0, len(lines) - count) :] if count else []


def keep_bytes(text: str, kind: str, count: int) -> str:
    """The first or last `count` bytes of `text`, as `head -c`/`tail -c` cut it.

    The cut is made on the encoded bytes, so it lands exactly where the program
    would even in the middle of a character. `surrogateescape` carries a partial
    character through unchanged, so what the sink writes out is the byte string
    the pipeline would have produced.
    """
    data = text.encode("utf-8", "surrogateescape")
    # `max(0, len(data) - count)` rather than `-count`: a zero count keeps
    # nothing instead of keeping everything, and a count larger than the text
    # keeps all of it instead of counting back from the end.
    cut = data[:count] if kind == "head" else data[max(0, len(data) - count) :]
    return cut.decode("utf-8", "surrogateescape")


def _match_lines(text: str, stage: Stage) -> tuple[str, str, int]:
    from ..mdm.runtime_request import runtime_answer

    program, *arguments = stage
    unfinished = f"hol-guard: {program}: the output filter did not finish\n"
    data = text.encode("utf-8", "surrogateescape")
    if len(data) > _MATCH_INPUT_LIMIT:
        return "", f"hol-guard: {program}: the captured output is too large to filter\n", 2
    sent = False

    def request() -> dict[str, object]:
        # Built only once the runtime has offered the feature, so a `None`
        # answer after this ran is a runtime that failed, not one that is
        # missing.
        nonlocal sent
        sent = True
        return {
            "schema": _MATCH_SCHEMA,
            "program": program,
            "arguments": arguments,
            "input": base64.b64encode(data).decode("ascii"),
        }

    answer = runtime_answer(
        _MATCH_FEATURE,
        _MATCH_COMMAND,
        request,
        output_limit=_MATCH_OUTPUT_LIMIT,
        timeout_seconds=_MATCH_TIMEOUT_SECONDS,
    )
    if answer is None and sent:
        return "", unfinished, 2
    if answer is None:
        # The shape was accepted before the core ran, so the core has already
        # done its work: a missing matcher gets the status a shell gives a
        # missing program, not an exception from the wrapper.
        return "", f"hol-guard: {program}: native runtime unavailable\n", 127
    stdout, stderr, status = answer.get("stdout"), answer.get("stderr"), answer.get("status")
    if not isinstance(stdout, str) or not isinstance(stderr, str) or type(status) is not int:
        return "", unfinished, 2
    try:
        output = base64.b64decode(stdout, validate=True)
    except (binascii.Error, ValueError):
        return "", unfinished, 2
    # `surrogateescape` on the matcher's output as well as its input: a byte
    # bound earlier in the chain can hand the matcher a partial character, and
    # the bytes it prints back are the pipeline's bytes.
    return output.decode("utf-8", "surrogateescape"), stderr, status


def _apply_filters_compat(text: str, stages: tuple[Stage, ...]) -> tuple[str, str, int]:
    """Keep the older and unbounded-input path before native chain selection."""
    errors: list[str] = []
    status = 0
    for stage in stages:
        if stage[0] in {"head", "tail"}:
            if len(stage) == 3 and stage[1] == "-c":
                text = keep_bytes(text, stage[0], int(stage[2]))
            else:
                text = "".join(keep_lines(text.splitlines(keepends=True), stage[0], int(stage[1])))
            status = 0
            continue
        text, error, status = _match_lines(text, stage)
        errors.append(error)
    return text, "".join(errors), status


def _chain_supported(stages: tuple[Stage, ...]) -> bool:
    # These are compatibility boundaries, not an authority grammar. The
    # runtime independently revalidates every matcher against its classifier.
    if not 1 <= len(stages) <= 3:
        return False
    matchers = 0
    for stage in stages:
        if not stage:
            return False
        if stage[0] in {"head", "tail"}:
            if len(stage) == 2:
                count = stage[1]
            elif len(stage) == 3 and stage[1] == "-c":
                count = stage[2]
            else:
                return False
            if not 1 <= len(count) <= 6 or not count.isascii() or not count.isdecimal():
                return False
        elif stage[0] in _CHAIN_MATCHERS:
            matchers += 1
        else:
            return False
    # Cutting lines and bytes never expands the one matcher reply.
    return matchers == 1


def _chain_escaped_input_bound(data_size: int, stages: tuple[Stage, ...]) -> int:
    # runtime_answer's ASCII JSON travels as a string in the launcher's JSON.
    # The twice-escaped argument can expand to <= 24 bytes per character,
    # plus its quotes and comma; base64's alphabet needs no double escaping.
    # The margin covers the fixed schema, fields, arrays and separators.
    metadata = 512 + sum(8 + 24 * len(word) for stage in stages for word in stage)
    return metadata + 4 * ((data_size + 2) // 3)


def _chain_request_fits(data_size: int, stages: tuple[Stage, ...]) -> bool:
    # Early conservative selection before allocating encoded input. The
    # selected runtime's exact path and isolated environment are accounted
    # for separately, before the request callback runs.
    return _chain_escaped_input_bound(data_size, stages) <= _CHAIN_REQUEST_LIMIT


def _native_chain(text: str, stages: tuple[Stage, ...]) -> tuple[str, str, int] | None:
    from ..mdm.runtime_request import runtime_answer
    from ..native_process_stop_scope import native_process_stop_requested

    if not _chain_supported(stages) or len(text) > _MATCH_INPUT_LIMIT or not _chain_request_fits(len(text), stages):
        return None
    try:
        data = text.encode("utf-8", "surrogateescape")
    except UnicodeError:
        return None
    if len(data) > _MATCH_INPUT_LIMIT or not _chain_request_fits(len(data), stages):
        return None
    if _RECOMBINING_BYTES.search(text) and data.decode("utf-8", "surrogateescape") != text:
        # Python's line cuts see the original code points, not a newly decoded
        # string. Keep that behavior before choosing a byte-native owner.
        return None
    unavailable = ("", "hol-guard: the output filter chain did not finish\n", 2)
    if native_process_stop_requested():
        return unavailable
    selected = False

    def request() -> dict[str, object]:
        nonlocal selected
        selected = True
        return {"schema": _CHAIN_SCHEMA, "stages": stages, "input": base64.b64encode(data).decode("ascii")}

    answer = runtime_answer(
        _CHAIN_FEATURE,
        _MATCH_COMMAND,
        request,
        output_limit=_MATCH_OUTPUT_LIMIT,
        timeout_seconds=_MATCH_TIMEOUT_SECONDS,
        bounded_input=True,
        launcher_escaped_input_upper_bound=_chain_escaped_input_bound(len(data), stages),
    )
    if answer is None:
        return unavailable if selected or native_process_stop_requested() else None
    stdout, stderr, status = answer.get("stdout"), answer.get("stderr"), answer.get("status")
    if (
        set(answer) != {"stdout", "stderr", "status"}
        or not isinstance(stdout, str)
        or not isinstance(stderr, str)
        or type(status) is not int
        or (all(stage[0] in {"head", "tail"} for stage in stages) and (stderr or status != 0))
    ):
        return unavailable
    try:
        output = base64.b64decode(stdout, validate=True)
    except (binascii.Error, ValueError):
        return unavailable
    return output.decode("utf-8", "surrogateescape"), stderr, status


def apply_filters(text: str, stages: tuple[Stage, ...]) -> tuple[str, str, int]:
    """Apply the complete bounded chain through its selected native owner."""
    projected = _native_chain(text, stages)
    return _apply_filters_compat(text, stages) if projected is None else projected
