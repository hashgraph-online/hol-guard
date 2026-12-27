"""Bounded retrieval syntax recognition; no URLs or instructions are executed."""

from __future__ import annotations

import re
import shlex
from ipaddress import IPv6Address
from urllib.parse import urlsplit

_READ_ONLY_CURL_FLAGS = {
    "--silent",
    "--show-error",
    "--fail",
    "--location",
    "--head",
    "--compressed",
    "--no-progress-meter",
}
# Only names that identify public content. Any other placeholder could be filled with a secret.
_PLACEHOLDER_RE = re.compile(
    r"<(?:owner|org|user|repo|file|filename|path|sha|commit|branch|tag|ref|revision|version|name|id)>", re.I
)


def _parse_fence_boundary(line: str) -> tuple[str, str] | None:
    """Parse one Markdown fence boundary without regex backtracking."""

    if line.endswith("\r\n"):
        body = line[:-2]
    elif line.endswith(("\r", "\n")):
        body = line[:-1]
    else:
        body = line
    body = body.lstrip(" \t")
    if not body or body[0] not in {"`", "~"}:
        return None
    marker = body[0]
    width = len(body) - len(body.lstrip(marker))
    if width < 3:
        return None
    return body[:width], body[width:]


def read_only_curl_spans(content: str) -> tuple[tuple[int, int], ...]:
    """Index complete, bounded shell fences containing only literal retrievals.

    A whole block must qualify. Process substitution and downloads followed by
    execution cannot be exempted merely because one line looks like a GET.
    """
    if any(char in content for char in "\v\f\x85\u2028\u2029"):
        return ()
    spans = []
    fence = ""
    body_start = 0
    offset = 0
    safe = False
    saw_command = False
    for line in content.splitlines(keepends=True):
        boundary = _parse_fence_boundary(line)
        if not fence:
            if boundary is not None:
                boundary_fence, boundary_info = boundary
                fence = boundary_fence
                safe = boundary_info.strip() in {"", "bash", "sh", "shell"}
                body_start = offset + len(line)
                saw_command = False
        elif (
            boundary is not None
            and boundary[0][0] == fence[0]
            and len(boundary[0]) >= len(fence)
            and not boundary[1].strip()
        ):
            if safe and saw_command and offset - body_start <= 65536:
                spans.append((body_start, offset))
            fence = ""
        elif line.lstrip().startswith("#"):
            safe = safe and not line.rstrip("\r\n").endswith("\\")
        elif line.strip():
            safe = safe and (is_read_only_curl(line, 0) or _is_header_lookup(line) or _is_github_api_read(line))
            saw_command = True
        offset += len(line)
    return tuple(spans)


def _pipeline(line: str) -> list[list[str]] | None:
    """Split one line at unquoted pipes; any other shell composition is refused.

    An unquoted filename pattern after a pipe is refused too, because the shell
    could turn it into file names for the next command to read.
    """
    command = line.rstrip("\r\n")
    if len(command) > 16384 or any(char in command for char in "$`\\"):
        return None
    if any((ord(char) < 32 and char != "\t") or ord(char) >= 127 for char in command):
        return None
    stages = [""]
    quote = ""
    for char in command:
        if quote:
            quote = "" if char == quote else quote
        elif char in "\"'":
            quote = char
        elif char == "|":
            stages.append("")
            continue
        elif char in ";&<>(){}" or (len(stages) > 1 and char in "*?[~"):
            return None
        stages[-1] += char
    try:
        return [shlex.split(stage) for stage in stages]
    except ValueError:
        return None


def _is_header_lookup(line: str) -> bool:
    """Recognize ``curl -I URL | grep PATTERN``, which prints matching response headers.

    A HEAD request carries no response body, so there is nothing to run. Listed
    placeholders such as ``<owner>`` may stand in for parts of the URL path.
    """
    stages = _pipeline(line)
    if stages is None or not 1 <= len(stages) <= 2 or stages[0][:1] != ["curl"]:
        return False
    urls = []
    heads = False
    arguments = iter(stages[0][1:])
    for token in arguments:
        if token in _READ_ONLY_CURL_FLAGS or re.fullmatch(r"-[fsSLI]+", token):
            heads = heads or token == "--head" or (not token.startswith("--") and "I" in token)
        elif token == "--url":
            urls.append(next(arguments, ""))
        else:
            urls.append(token)
    if not heads or len(urls) != 1 or not _literal_retrieval_url(_fill_path_placeholders(urls[0])):
        return False
    if len(stages) == 1:
        return True
    name, *options = stages[1] or [""]
    patterns = [option for option in options if re.fullmatch(r"-[iEFovwn]+", option) is None]
    return name == "grep" and len(patterns) == 1 and not patterns[0].startswith("-")


def _is_github_api_read(line: str) -> bool:
    """Recognize ``gh api repos/... [--jq FILTER]``, a GET that prints JSON."""
    stages = _pipeline(line)
    if stages is None or len(stages) != 1 or stages[0][:2] != ["gh", "api"]:
        return False
    path, *options = stages[0][2:] or [""]
    if re.fullmatch(r"/?repos(?:/[A-Za-z0-9_.-]+)+", _PLACEHOLDER_RE.sub("x", path)) is None:
        return False
    # jq can print environment values, so a filter that names them is not a plain read.
    return not options or (len(options) == 2 and options[0] in {"--jq", "-q"} and "env" not in options[1].lower())


def _fill_path_placeholders(url: str) -> str:
    scheme, separator, rest = url.partition("://")
    host, slash, path = rest.partition("/")
    filled = _PLACEHOLDER_RE.sub("x", path)
    if any(char in filled for char in "|;&<>()"):
        return ""
    return f"{scheme}{separator}{host}{slash}{filled}"


def is_read_only_curl(content: str, start: int) -> bool:
    """Recognize one literal retrieval, not permission to execute the command.

    The caller joins shell continuations first. Unknown options, shell
    composition, authentication and arbitrary query semantics retain findings.
    """
    line_start = content.rfind("\n", 0, start) + 1
    if content[line_start:start].strip():
        return False
    end = content.find("\n", start)
    command = content[start : end if end != -1 else len(content)]
    if end != -1 and command.endswith("\r"):
        command = command[:-1]
    if len(command) > 16384 or any(char in command for char in "$`|;&<>(){}"):
        return False
    if any((ord(char) < 32 and char != "\t") or ord(char) >= 127 for char in command):
        return False
    try:
        tokens = shlex.split(command)
    except ValueError:
        return False
    if not tokens or tokens[0] != "curl":
        return False
    saw_url = False
    args = iter(tokens[1:])
    for token in args:
        if token in _READ_ONLY_CURL_FLAGS or re.fullmatch(r"-[fsSLI]+", token):
            continue
        if token in {"-X", "--request"}:
            if next(args, None) not in {"GET", "HEAD"}:
                return False
            continue
        if token == "--url":
            token = next(args, "")
        if saw_url or not _literal_retrieval_url(token):
            return False
        saw_url = True
    return saw_url


def _literal_retrieval_url(token: str) -> bool:
    """Validate URL syntax explicitly across supported Python parser versions."""
    if len(token) > 4096 or not token.startswith(("https://", "http://")):
        return False
    if any(ord(char) <= 32 or ord(char) >= 127 or char == "\\" for char in token):
        return False
    try:
        parsed = urlsplit(token)
        if not parsed.hostname or "@" in parsed.netloc:
            return False
        if parsed.port is not None and not 1 <= parsed.port <= 65535:
            return False
        if any(char in part for part in (parsed.path, parsed.query, parsed.fragment) for char in "[]{}"):
            return False
        if "[" in parsed.netloc or "]" in parsed.netloc:
            authority = re.fullmatch(r"\[([^\[\]]+)\](?::[0-9]+)?", parsed.netloc)
            if authority is None:
                return False
            address, separator, zone = authority.group(1).partition("%")
            if separator and re.fullmatch(r"(?:25)?[A-Za-z0-9_.-]{1,32}", zone) is None:
                return False
            IPv6Address(address)
        elif re.fullmatch(r"[A-Za-z0-9.-]+(?::[0-9]+)?", parsed.netloc) is None:
            return False
    except ValueError:
        return False
    # One bounded pagination/representation field, not an arbitrary value.
    # Encoded names, duplicates and additional query parameters stay flagged.
    if parsed.query:
        key, separator, value = parsed.query.partition("=")
        if not separator:
            return False
        if key in {"page", "limit", "per_page", "offset"}:
            return re.fullmatch(r"[0-9]{1,4}", value) is not None
        if key == "format":
            return value in {"json", "xml", "text", "csv", "yaml"}
        return False
    return True
