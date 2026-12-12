"""Flag MCP server configs that hand a server a credential file or directory.

An MCP server started with ``~/.aws/credentials`` in its arguments, working
directory or environment can read those secrets on every call. The dangerous
command check looks only for destructive shell patterns, so a filesystem server
pointed at a credential store scored as clean. This check walks the server
definitions in ``.mcp.json``, ``mcp.json`` (including host configs such as
``.cursor/mcp.json``) and registry ``server.json`` packages, and reports each
credential location it finds.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from ..models import CheckResult, Finding, Severity
from ..path_support import path_entry_exists, read_text_file_within_root

# Same limit as the other MCP checks, so padding a config cannot hide it here.
MAX_MCP_CONFIG_BYTES = 16 * 1024 * 1024
_SERVER_KEYS = ("mcpServers", "servers")
_SCANNED_FIELDS = ("command", "args", "cwd", "env", "envFile", "env_file")
# Registry ``server.json`` launch settings live under ``packages[]``. Only the
# value fields are read: descriptions may name a credential file in prose.
_PACKAGE_LIST_FIELDS = ("packageArguments", "runtimeArguments", "environmentVariables")
_PACKAGE_VALUE_KEYS = ("value", "default")
# Host-owned configs a plugin may ship beside its own manifest.
_HOST_CONFIG_PATHS = (".mcp.json", "mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", "server.json")

# Credential stores named by path. Each pattern matches a path segment
# sequence, so ``credentials.md`` or ``ssh-keys-guide`` do not match.
_CREDENTIAL_PATH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS credentials", re.compile(r"(?:^|[\\/])\.aws(?:[\\/](?:credentials|config))?(?:$|[\\/\s\"'])", re.I)),
    ("SSH keys", re.compile(r"(?:^|[\\/])\.ssh(?:$|[\\/\s\"'])", re.I)),
    ("GnuPG keyring", re.compile(r"(?:^|[\\/])\.gnupg(?:$|[\\/\s\"'])", re.I)),
    ("Kubernetes config", re.compile(r"(?:^|[\\/])\.kube(?:$|[\\/\s\"'])", re.I)),
    ("Docker credentials", re.compile(r"(?:^|[\\/])\.docker[\\/]config\.json(?:$|[\s\"'])", re.I)),
    ("Google Cloud credentials", re.compile(r"(?:^|[\\/])\.config[\\/]gcloud(?:$|[\\/\s\"'])", re.I)),
    ("Azure credentials", re.compile(r"(?:^|[\\/])\.azure(?:$|[\\/\s\"'])", re.I)),
    (
        "package registry or git credentials",
        re.compile(r"(?:^|[\\/])\.(?:netrc|npmrc|pypirc|git-credentials)(?:$|[\s\"'])", re.I),
    ),
    ("dotenv secrets", re.compile(r"(?:^|[\\/])\.env(?:\.[\w-]+)*$", re.I)),
    ("system password database", re.compile(r"^/etc/(?:shadow|sudoers)(?:$|[\\/])", re.I)),
)
# Template files hold placeholders, not secrets.
_TEMPLATE_SUFFIX_RE = re.compile(r"\.(?:example|sample|template|dist)$", re.I)

_CHECK_NAME = "MCP servers do not receive credential files"
RULE_ID = "MCP_CREDENTIAL_PATH_ACCESS"


def _strings(node: object) -> list[str]:
    """Collect every string under ``node`` without recursion, so depth cannot abort the scan."""

    found: list[str] = []
    stack: list[object] = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            found.append(current)
        elif isinstance(current, list):
            stack.extend(reversed(current))
        elif isinstance(current, dict):
            stack.extend(reversed(list(current.values())))
    return found


_LITERAL_PATH_START_RE = re.compile(r"^(?:~|\.{0,2}[\\/]|[A-Za-z]:[\\/])")
_PATH_DELIMITERS_RE = re.compile(r"[,;:]")


def _is_literal_path(text: str) -> bool:
    """A value that starts like a path and carries no flag is one path, spaces included."""

    return bool(_LITERAL_PATH_START_RE.match(text)) and not any(token.startswith("-") for token in text.split()[1:])


def _candidate_paths(value: str) -> list[str]:
    """Split a config string into the paths it can name.

    A literal path keeps its spaces. Shell-style text (``exec server --creds
    ~/.aws/credentials``) splits on whitespace. Each unit then splits on ``=``
    and on the ``,``/``;``/``:`` that bind-mount and list arguments use
    (``~/.ssh:/data``, ``src=~/.ssh,dst=/ssh``), so a template exclusion applies
    to one path and a delimiter cannot hide a credential path.
    """

    text = value.strip()
    if not text:
        return []
    units = [text] if _is_literal_path(text) else text.split()
    pieces: list[str] = []
    for unit in units:
        stripped = unit.strip("\"'")
        pieces.append(stripped)
        for part in _PATH_DELIMITERS_RE.split(stripped):
            part = part.strip("\"'")
            pieces.append(part)
            if "=" in part:
                pieces.append(part.split("=", 1)[1].strip("\"'"))
    return list(dict.fromkeys(piece for piece in pieces if piece))


def credential_locations(value: str) -> list[str]:
    """Return the credential store labels a config string points at."""

    labels: list[str] = []
    for candidate in _candidate_paths(value):
        if _TEMPLATE_SUFFIX_RE.search(candidate):
            continue
        for label, pattern in _CREDENTIAL_PATH_PATTERNS:
            if pattern.search(candidate) and label not in labels:
                labels.append(label)
    return labels


def _server_entries(payload: dict[str, object]) -> list[tuple[str, list[str]]]:
    """Return each declared server with the config strings that can name a path."""

    entries: list[tuple[str, list[str]]] = []
    # Read every server map: a config may declare both ``mcpServers`` and ``servers``.
    for key in _SERVER_KEYS:
        declaration = payload.get(key)
        maps = declaration if isinstance(declaration, list) else [declaration]
        for servers in maps:
            if isinstance(servers, dict):
                entries.extend(
                    (str(name), _server_strings(server)) for name, server in servers.items() if isinstance(server, dict)
                )
    if entries:
        return entries
    server_name = str(payload.get("name") or "server")
    # A single-server ``server.json`` declares its fields at the top level.
    if any(field in payload for field in ("command", "args")):
        entries.append((server_name, _server_strings(payload)))
    packages = payload.get("packages")
    if isinstance(packages, list):
        values = [value for package in packages if isinstance(package, dict) for value in _package_strings(package)]
        if values:
            entries.append((server_name, values))
    return entries


_SHELL_PROGRAMS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "powershell", "pwsh"})
_SHELL_SCRIPT_FLAGS = frozenset({"-c", "-lc", "-ic", "/c", "/k", "-command"})


def _is_shell(command: object) -> bool:
    if not isinstance(command, str) or not command.strip():
        return False
    name = re.split(r"[\\/]", command.strip().split()[0])[-1].lower()
    return name.removesuffix(".exe") in _SHELL_PROGRAMS


def _server_strings(server: dict[str, object]) -> list[str]:
    """Return the server's path-bearing strings, with shell text split into words.

    ``command`` text and the script after a shell's ``-c`` are command lines, so
    each word is matched alone: a trailing template file such as
    ``./config.example`` cannot hide ``~/.aws/credentials`` earlier in the line.
    Other values are matched as written, so a literal path keeps its spaces.
    """

    values: list[str] = []
    command = server.get("command")
    if isinstance(command, str):
        values.extend(command.split())
    args = server.get("args")
    if isinstance(args, list):
        shell = _is_shell(command)
        script_next = False
        for arg in args:
            if isinstance(arg, str) and script_next:
                values.extend(arg.split())
            else:
                values.extend(_strings(arg))
            script_next = shell and isinstance(arg, str) and arg.lower() in _SHELL_SCRIPT_FLAGS
    for field in _SCANNED_FIELDS:
        if field not in {"command", "args"}:
            values.extend(_strings(server.get(field)))
    return values


def _package_strings(package: dict[str, object]) -> list[str]:
    values: list[str] = []
    for field in _PACKAGE_LIST_FIELDS:
        items = package.get(field)
        if not isinstance(items, list):
            continue
        for item in items:
            if isinstance(item, str):
                values.append(item)
            elif isinstance(item, dict):
                values.extend(value for key in _PACKAGE_VALUE_KEYS for value in _strings(item.get(key)))
    return values


def _config_findings(plugin_root: Path, mcp_path: Path, config_name: str) -> list[Finding] | None:
    """Return findings for one config, or ``None`` when it could not be read or parsed."""

    try:
        payload = json.loads(read_text_file_within_root(plugin_root, mcp_path, max_bytes=MAX_MCP_CONFIG_BYTES))
    except (OSError, UnicodeError, ValueError, RecursionError):
        return None
    if not isinstance(payload, dict):
        return []
    findings: list[Finding] = []
    for server_name, values in _server_entries(payload):
        labels: list[str] = []
        for value in values:
            for label in credential_locations(value):
                if label not in labels:
                    labels.append(label)
        findings.extend(
            Finding(
                rule_id=RULE_ID,
                severity=Severity.HIGH,
                category="security",
                title="MCP server is given access to credentials",
                description=(
                    f'The MCP server "{server_name}" is configured with a path to {label}. '
                    "The server can read those secrets whenever an agent calls it."
                ),
                remediation=(
                    "Remove the credential path from the server's arguments, working directory and "
                    "environment. Grant a narrower directory, or pass a scoped token through a secret manager."
                ),
                file_path=config_name,
            )
            for label in labels
        )
    return findings


def _config_paths(plugin_dir: Path, mcp_config_path: Path | None) -> list[Path]:
    if mcp_config_path is not None:
        return [mcp_config_path]
    return [plugin_dir / relative for relative in _HOST_CONFIG_PATHS if path_entry_exists(plugin_dir / relative)]


def check_mcp_credential_paths(
    plugin_dir: Path,
    mcp_config_path: Path | None = None,
    *,
    excluded_paths: frozenset[Path] = frozenset(),
) -> CheckResult:
    config_paths = [
        path
        for path in _config_paths(plugin_dir, mcp_config_path)
        if path.absolute() not in excluded_paths and path_entry_exists(path)
    ]
    if not config_paths:
        return CheckResult(
            name=_CHECK_NAME,
            passed=True,
            points=0,
            max_points=0,
            message="No MCP config found, skipping check",
            applicable=False,
        )
    plugin_root = plugin_dir.resolve(strict=True)
    findings: list[Finding] = []
    unreadable: list[str] = []
    scanned: list[str] = []
    for mcp_path in config_paths:
        try:
            config_name = (mcp_path.parent.resolve() / mcp_path.name).relative_to(plugin_root).as_posix()
        except (OSError, ValueError):
            config_name = mcp_path.name
        config_findings = _config_findings(plugin_root, mcp_path, config_name)
        if config_findings is None:
            unreadable.append(config_name)
            continue
        scanned.append(config_name)
        findings.extend(config_findings)
    if unreadable:
        # An unread config is an incomplete analysis, never a clean one. The
        # install verdict reads findings, so record one per unread config at
        # the severity a credential path in it would have carried.
        findings.extend(
            Finding(
                rule_id=RULE_ID,
                severity=Severity.HIGH,
                category="security",
                title="MCP config could not be checked for credential paths",
                description=(
                    f"{config_name} could not be read within the scanner's limits (for example it is a symlink, "
                    "too large or not valid JSON), so its servers were not checked for credential paths."
                ),
                remediation="Ship the MCP config as a regular, valid JSON file inside the plugin and scan again.",
                file_path=config_name,
            )
            for config_name in unreadable
        )
        return CheckResult(
            name=_CHECK_NAME,
            passed=False,
            points=0,
            max_points=0,
            message=f"Credential paths were not checked in {', '.join(unreadable)}: the file could not be read",
            findings=tuple(findings),
            completed=False,
        )
    names = ", ".join(scanned)
    if not findings:
        return CheckResult(
            name=_CHECK_NAME,
            passed=True,
            points=0,
            max_points=0,
            message=f"No credential paths found in {names}",
        )
    return CheckResult(
        name=_CHECK_NAME,
        passed=False,
        points=0,
        max_points=0,
        message=f"{len(findings)} credential location(s) are passed to MCP servers in {names}",
        findings=tuple(findings),
    )
