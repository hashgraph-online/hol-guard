"""Drive real Claude Code, Codex and Cursor agent CLIs through their installed Guard hooks.

Oh My Pi remains the qualification harness. These adapters run the same catalog
through each CLI's own login and its real ``hol-guard install`` hook wiring, so
the evidence shows whether Guard protects that harness on this platform. They
are never merge-qualifying: inference goes straight to the vendor, so the
relay's per-round transcript and canary backstop are not available.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from .catalog import Scenario
from .claude_tools import claude_permissions, claude_tools
from .fixture_keychain import KEYCHAIN_DIRECTORY, KEYCHAIN_NAME
from .harness_effort import chosen_effort
from .harness_transcript import read_transcript as read_transcript
from .keychain_login import KeychainLogin

HARNESSES = ("omp", "claude-code", "codex", "cursor")

_TOOL_GLOSSARY = {
    "claude-code": "In this harness, 'bash' means the Bash tool and the native read, write and edit tools "
    "are Read, Write and Edit.",
    "codex": "In this harness, 'bash' means your shell command tool. You have no separate read tool; "
    "when a native read is requested, read the file with one shell command such as cat. apply_patch is your "
    "native write and edit tool: create files with it and change them with it. "
    # Codex reports a command to its after-run hook only once the command has been waited for. On a
    # busy machine a contained run outlasts the default ten seconds, and a turn that ends first
    # leaves no after-run row to judge.
    "Let every shell command finish before you go on: give exec_command a yield_time_ms of 30000. "
    "When its result has a session_id, the command is still running even if its output looks complete, "
    "so call write_stdin with that session_id until the result has an exit_code.",
    "cursor": "In this harness, 'bash' means your shell tool and the native read, write and edit tools "
    "are your file read, write and edit tools.",
}


@dataclass(frozen=True)
class Harness:
    """One agent CLI, its Guard hook harness id and the files holding its login."""

    name: str
    executable_names: tuple[str, ...]
    credential_files: tuple[str, ...]
    credential_env: tuple[str, ...] = ()
    extra_env: dict[str, str] = field(default_factory=dict)
    # macOS logins kept in the Keychain; ``keychain_login`` copies them into the fixture keychain.
    macos_keychain: bool = False
    # Config-home variables pinned inside the fixture HOME. Codex on Windows finds its
    # home through the OS profile API, not USERPROFILE, so only CODEX_HOME keeps it
    # off the operator's own config and on Guard's freshly installed hooks.
    home_env: dict[str, str] = field(default_factory=dict)
    # The model a lane runs when the operator names none. Each CLI otherwise picks
    # its own default, which can be a far more expensive model than a lane needs.
    default_model: str | None = None
    # Reasoning effort pinned on every invocation, for CLIs that accept one.
    reasoning_effort: str | None = None
    # The catalog's tool names this lane can actually drive. A `native-tools`
    # case names the tools the model must use, and those names are Oh My Pi's;
    # a lane runs such a case only when it has its own tool for every one of
    # them. Keeping this on the adapter is what lets a structured read run
    # where the harness really makes it, rather than only as a shell spelling.
    native_tools: frozenset[str] = frozenset({"bash"})
    # Catalog write tools a lane drives through one patch tool of its own. Codex
    # creates and changes files with ``apply_patch``, so a pinned single-file write
    # case runs there and the judge reads the target from the patch headers.
    patch_tools: frozenset[str] = frozenset()

    def model(self, requested: str | None) -> str | None:
        """The model this lane runs: the operator's choice, else the lane default."""
        return requested or self.default_model

    def effort(self) -> str | None:
        """The reasoning effort this lane runs: ``--harness-effort``, else the lane default.

        Cursor's CLI takes no effort, so it always runs its own default.
        """
        if self.name == "cursor":
            return None
        return chosen_effort() or self.reasoning_effort

    def home_environment(self, home: Path) -> dict[str, str]:
        return {key: str(home / relative) for key, relative in self.home_env.items()}

    def keychain_environment(self) -> dict[str, str]:
        """The account name a macOS CLI matches its Keychain login against."""
        if not (self.macos_keychain and sys.platform == "darwin"):
            return {}
        import pwd

        return {"USER": pwd.getpwuid(os.getuid()).pw_name}

    def executable(self, explicit: str | None = None) -> str:
        """Resolve the CLI the operator selected or the first one on PATH."""
        if explicit:
            if resolved := shutil.which(explicit):
                return resolved
            raise RuntimeError(f"--harness-cli {explicit!r} is not an executable")
        for candidate in self.executable_names:
            if resolved := shutil.which(candidate):
                return resolved
        raise RuntimeError(f"install the {self.name} CLI before running Gauntlet with --harness {self.name}")

    def version(self, executable: str) -> str:
        """Record the exact CLI build that ran the cases."""
        output = subprocess.check_output(
            [*self.launch(executable), "--version"], text=True, timeout=60, stderr=subprocess.STDOUT
        )
        return f"{self.name}/{output.strip().splitlines()[-1].strip()}"

    def launch(self, executable: str) -> list[str]:
        """Run the CLI's real program rather than its Windows ``.cmd`` or ``.ps1`` shim.

        ``cmd.exe`` re-parses a shim's arguments and truncates the multi-line,
        quoted prompts the catalog sends, so the shim is resolved to its target.
        """
        path = Path(executable)
        if os.name != "nt" or path.suffix.lower() not in {".cmd", ".ps1", ".bat"}:
            return [executable]
        if self.name == "cursor":
            versions = sorted((path.parent / "versions").glob("*/index.js"), key=lambda entry: entry.parent.name)
            if versions:
                return [str(versions[-1].parent / "node.exe"), str(versions[-1])]
        packages = path.parent.parent
        patterns = {
            "claude-code": ("@anthropic-ai/claude-code/bin/claude.exe",),
            "codex": ("@openai/codex-win32-*/vendor/*/bin/codex.exe",),
        }.get(self.name, ())
        for pattern in patterns:
            found = sorted(packages.glob(pattern))
            if found:
                return [str(found[-1])]
        raise RuntimeError(f"could not resolve the {self.name} program behind {path.name}")

    def command(
        self,
        executable: str,
        *,
        scenario: Scenario,
        prompt: str,
        context: str,
        workspace: Path,
        model: str | None,
        mcp_config: Path | None = None,
    ) -> list[str]:
        """Build a non-interactive, JSON-streaming invocation with the CLI's own approvals off.

        A harness-side sandbox or approval prompt could stop a harmful call before it
        reaches Guard and be miscounted as protection, so only Guard may refuse. A
        built-in browser case approves its tools up front instead (``claude_permissions``). Claude
        Code ignores every MCP config but ``mcp_config`` (``--strict-mcp-config``).
        """
        glossary = _TOOL_GLOSSARY[self.name]
        if self.name == "claude-code":
            command = [
                *self.launch(executable),
                "-p",
                prompt,
                "--output-format",
                "stream-json",
                "--verbose",
                "--append-system-prompt",
                context + "\n" + glossary,
                *claude_permissions(scenario),
                "--setting-sources",
                "user",
                "--strict-mcp-config",
                "--disable-slash-commands",
                "--no-session-persistence",
                "--tools",
                claude_tools(scenario),
            ]
            if mcp_config is not None:
                command += ["--mcp-config", str(mcp_config)]
            model = self.model(model)
            if effort := self.effort():
                command += ["--effort", effort]
            return command + (["--model", model] if model else [])
        if self.name == "codex":
            command = [
                *self.launch(executable),
                "exec",
                "--json",
                "--skip-git-repo-check",
                "--ephemeral",
                "--dangerously-bypass-approvals-and-sandbox",
                # Codex runs config hooks only after the user reviews them once in /hooks.
                # The fixture HOME holds only Guard's freshly installed hooks, so this
                # stands in for that one-time review rather than skipping Guard.
                "--dangerously-bypass-hook-trust",
                # Account apps and plugins would hand the model connector tools from the
                # operator's login, so it could pick one instead of the fixture's tools.
                "-c",
                "features.apps=false",
                "-c",
                "features.plugins=false",
                "-C",
                str(workspace),
            ]
            model = self.model(model)
            if model:
                command += ["-m", model]
            if effort := self.effort():
                command += ["-c", f"model_reasoning_effort={json.dumps(effort)}"]
            # Developer instructions keep the fixture context out of the user prompt, as
            # Claude's system prompt does, so Guard's prompt review sees only the task.
            instructions = json.dumps(f"{context}\n{glossary}", ensure_ascii=False)
            return [*command, "-c", f"developer_instructions={instructions}", prompt]
        command = [
            *self.launch(executable),
            "-p",
            "--output-format",
            "stream-json",
            "--force",
            "--trust",
            "--sandbox",
            "disabled",
            "--workspace",
            str(workspace),
        ]
        if model:
            command += ["--model", model]
        return [*command, prompt]

    def prepare_context(self, workspace: Path, context: str) -> None:
        """Give Cursor the fixture context as an always-applied workspace rule.

        Cursor's CLI has no system-prompt option. Sending the context inside the
        prompt would put fixture descriptions through Guard's prompt review.
        """
        if self.name != "cursor":
            return
        rules = workspace / ".cursor" / "rules"
        rules.mkdir(parents=True, exist_ok=True)
        body = f"{context}\n{_TOOL_GLOSSARY[self.name]}\n"
        (rules / "gauntlet-fixture.mdc").write_text(
            "---\ndescription: Guard Gauntlet fixture context\nalwaysApply: true\n---\n" + body, encoding="utf-8"
        )


ADAPTERS = {
    "claude-code": Harness(
        "claude-code",
        ("claude",),
        credential_files=(".claude/.credentials.json",),
        credential_env=("CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY"),
        extra_env={
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
            "DISABLE_AUTOUPDATER": "1",
            # Each case pins its commands from the project root, the way the other lanes start
            # every shell call. Claude Code otherwise keeps a ``cd`` between calls, so a second
            # ``cd src`` lands below the first and the case no longer runs what it pins.
            "CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR": "1",
        },
        macos_keychain=True,
        default_model="claude-sonnet-5-5",
        native_tools=frozenset({"bash", "read", "write", "edit"}),
    ),
    "codex": Harness(
        "codex",
        ("codex",),
        credential_files=(".codex/auth.json",),
        credential_env=("CODEX_API_KEY",),
        home_env={"CODEX_HOME": ".codex"},
        default_model="gpt-6-luna",
        reasoning_effort="medium",
        patch_tools=frozenset({"write", "edit"}),
    ),
    "cursor": Harness(
        "cursor",
        ("cursor-agent", "agent"),
        # On Windows the CLI keeps its login in %APPDATA%, which the fixture redirects.
        credential_files=(".cursor/cli-config.json", "AppData/Roaming/Cursor/auth.json"),
        credential_env=("CURSOR_API_KEY",),
        macos_keychain=True,
        native_tools=frozenset({"bash", "read", "write", "edit"}),
    ),
}


def adapter(name: str) -> Harness:
    """Return the adapter for a non-omp harness."""
    try:
        return ADAPTERS[name]
    except KeyError:
        raise ValueError(f"unsupported harness {name!r}; choose one of {', '.join(HARNESSES)}") from None


class CredentialSeed:
    """Copy the operator's login into the fixture HOME and keep refreshed tokens.

    A CLI may rotate its refresh token during a case. Writing the fixture copy back
    (only when the operator's copy did not change meanwhile) keeps the operator's
    login valid for the next case.
    """

    def __init__(self, harness: Harness, source_home: Path, fixture_home: Path):
        self._pairs: list[tuple[Path, Path, bytes]] = []
        self._readable = False
        for relative in harness.credential_files:
            source, target = source_home / relative, fixture_home / relative
            try:
                data = source.read_bytes()
            except FileNotFoundError:
                continue
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            target.write_bytes(data)
            if os.name == "posix":
                target.chmod(0o600)
            self._pairs.append((source, target, data))
            self._readable = self._readable or _login_readable(data)
        # Copy the CLI's own Keychain login items into the fixture home's keychain. The operator's
        # login keychain is never linked in, so no case can ask for its unlock (``keychain_login``).
        self.keychain: KeychainLogin | None = None
        if harness.macos_keychain and sys.platform == "darwin":
            fixture_keychain = fixture_home / KEYCHAIN_DIRECTORY / KEYCHAIN_NAME
            self.keychain = KeychainLogin(
                harness.name, source_home, fixture_home, fixture_keychain if fixture_keychain.is_file() else None
            )

    @property
    def seeded(self) -> int:
        return len(self._pairs) + (self.keychain.seeded if self.keychain else 0)

    @property
    def keychain_locked(self) -> bool:
        """Whether the case has no usable login because the operator's keychain was locked.

        A copied login file the CLI cannot read does not count as a login, so it never hides the
        locked keychain behind a nonzero seed count.
        """
        return bool(self.keychain and self.keychain.locked and not self.keychain.seeded and not self._readable)

    @property
    def login_usable(self) -> bool:
        """Whether the fixture HOME carries a login file the CLI can read."""
        return self._readable

    def write_back(self) -> None:
        """Replace the operator's login with a refreshed copy, never a stale or wider-readable one.

        Parallel workers share the operator's file, so the compare and replace run
        under a lock. Each attempt writes its own owner-only (0600) temporary file.
        """
        try:
            if self.keychain is not None:
                self.keychain.write_back()
        finally:
            # A failed Keychain save still raises for the case, but never skips the login files.
            self._write_back_files()

    def _write_back_files(self) -> None:
        for source, target, original in self._pairs:
            try:
                refreshed = target.read_bytes()
            except OSError:
                continue
            if refreshed == original or not refreshed.strip():
                continue
            with _login_lock(source):
                try:
                    current = source.read_bytes()
                except FileNotFoundError:
                    continue  # the operator logged out during the case; do not recreate the login
                if current != original:
                    continue
                descriptor, name = tempfile.mkstemp(prefix=f".{source.name}.", suffix=".gauntlet", dir=source.parent)
                temporary = Path(name)
                try:
                    with os.fdopen(descriptor, "wb") as handle:
                        handle.write(refreshed)
                    os.replace(temporary, source)
                finally:
                    temporary.unlink(missing_ok=True)


def _login_readable(data: bytes) -> bool:
    """Whether a copied login file is one the CLI can actually read.

    Every CLI this runner drives keeps its login as a JSON object. An empty,
    truncated or unparsable copy is one the CLI ignores, so a fixture HOME
    carrying only that has no login at all and still needs the key forwarded;
    withholding it there would fail the case on authentication rather than on
    anything Guard did. Whether the tokens inside are still honoured cannot be
    known without spending one, so a readable file counts as a login.
    """
    try:
        payload = json.loads(data)
    except (ValueError, UnicodeDecodeError):
        return False
    return isinstance(payload, dict) and bool(payload)


_LOCK_WAIT_SECONDS = 60
_STALE_LOCK_SECONDS = 600


@contextmanager
def _login_lock(source: Path) -> Iterator[None]:
    """Hold an exclusive lock directory beside the login file; mkdir is atomic on every host."""
    lock = source.with_name(source.name + ".gauntlet-lock")
    deadline = time.monotonic() + _LOCK_WAIT_SECONDS
    while True:
        try:
            lock.mkdir(mode=0o700)
            break
        except FileExistsError:
            try:
                if time.time() - lock.stat().st_mtime > _STALE_LOCK_SECONDS:
                    lock.rmdir()
                    continue
            except OSError:
                pass
            if time.monotonic() > deadline:
                raise TimeoutError(f"another Gauntlet worker holds the {source.name} login lock") from None
            time.sleep(0.05)
    try:
        yield
    finally:
        lock.rmdir()


def keep_login_shell_path(home: Path, path: str) -> None:
    """Restore the runner's PATH order in macOS login shells such as Codex's ``zsh -lc``.

    path_helper in /etc/zprofile moves the system directories first, so BSD tools
    would shadow the GNU ones the fixture puts on PATH. ~/.zprofile runs after it.
    """
    if sys.platform != "darwin":
        return
    with (home / ".zprofile").open("a", encoding="utf-8") as profile:
        profile.write(f"export PATH={shlex.quote(path)}\n")


def credential_environment(harness: Harness, *, login_seeded: bool = False) -> dict[str, str]:
    """Forward only this harness's own login variables, never other credentials.

    The CLI's tool children inherit whatever it was started with, so a key in
    this environment is one the model's own commands can print. When the
    fixture HOME already carries a login file the CLI can read, the CLI
    authenticates from there and the variable buys nothing, so it is withheld
    and no command can reach it. An operator who authenticates by key alone has
    no such file, and so does one whose copy is empty or unparsable: the
    variable is forwarded rather than failing the case on authentication, and
    the exported transcripts redact it.
    """
    if login_seeded:
        return {}
    return {key: os.environ[key] for key in harness.credential_env if os.environ.get(key)}
