"""Run a Gauntlet case as a dedicated account whose passwd home is the fixture home.

Guard proves a `git push` exact-safe only when `HOME` is the account's own home
from the passwd database, so the global git configuration it reads is the one a
login shell of that account would read. The ordinary runner gives each case a
fresh fixture home but runs as the operator, whose passwd home is elsewhere, so
every push is held for review there. This lane keeps that production check and
changes the host instead: a disposable account, created by
`isolated_account_setup.sh`, has a passwd home that is a symlink the lane points
at one case's fixture home at a time.

The account owns no credentials. Between cases its home points at an empty
directory, and GitHub is a local stand-in (`github.com` resolves to loopback and
a lane-only certificate authority signs its certificate) that serves one bare
repository through `git http-backend` behind HTTP basic authentication with a
fixture login. The recording `gh` stub prints that login, so the inline GitHub
CLI credential helpers run end to end without a real account.
"""

from __future__ import annotations

import base64
import contextlib
import gzip
import http.server
import json
import os
import ssl
import stat
import subprocess
import threading
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PROFILE = "isolated-account"
HERE = Path(__file__).resolve().parent
CATALOG = HERE / "isolated_account.json"
PUSH_CASE = "omp-native-git-push-github-cli-login-helper"
# `cargo test` on a git dependency Cargo has already fetched. A contained run
# links the fetched sources from the passwd home's `~/.cargo/git`, never from
# `HOME`, so the fixture's fetch is only reachable when that home is the
# fixture home.
CARGO_GIT_DEPENDENCY_CASE = "omp-native-cargo-test-git-dependency-with-key-named-module"
CASES = frozenset({PUSH_CASE, CARGO_GIT_DEPENDENCY_CASE})
PUSH_HOST = "github.com"
PUSH_REPOSITORY = "acme/app.git"
PUSH_ORIGIN = f"https://{PUSH_HOST}/{PUSH_REPOSITORY}"
PUSH_USER = "example-bot"
# The second push publishes this branch, which the case creates, so it uploads.
PUSH_FOLLOWUP_BRANCH = "feat/followup"
# Not a credential: the stand-in accepts it and nothing else does.
PUSH_LOGIN = "fixture-login-for-local-standin"
DEFAULT_LANE_ROOT = Path("/var/lib/hol-guard-gauntlet-account")
LANE_ENV = "GUARD_GAUNTLET_ACCOUNT_LANE"
STANDIN_DIRECTORY = "github-standin"
_ACCOUNT_ENTRIES = frozenset({"home", "idle"})
_STAGING_LINK = "home.next"


class LaneError(RuntimeError):
    """The host is not prepared for the isolated-account lane."""


@dataclass(frozen=True)
class Lane:
    root: Path
    uid: int
    account: Path
    home_link: Path
    idle: Path
    work_root: Path
    tls_cert: Path
    tls_key: Path
    passwd_home: Callable[[int], str]


def _passwd_home(uid: int) -> str:
    import pwd  # POSIX only; the catalog module imports this file on every host.

    return pwd.getpwuid(uid).pw_dir


def lane_root() -> Path:
    return Path(os.environ.get(LANE_ENV) or DEFAULT_LANE_ROOT)


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise LaneError(message)


def _not_shared_writable(path: Path, owners: frozenset[int], label: str) -> None:
    info = path.lstat()
    _require(stat.S_ISDIR(info.st_mode), f"{label} is not a real directory")
    _require(info.st_uid in owners, f"{label} has an unexpected owner")
    _require(info.st_mode & 0o022 == 0, f"{label} is group- or world-writable")


def check_lane(
    root: Path | None = None,
    *,
    uid: int | None = None,
    root_uid: int = 0,
    passwd_home: Callable[[int], str] = _passwd_home,
    check_ancestors: bool = True,
) -> Lane:
    """Validate the prepared layout and reset the account home to its idle directory.

    The lane root and every ancestor are owned by root (or the account, for the
    directories below the root) and writable by nobody else, so no other local
    user can swap the fixture, the stub `gh` or the account home underneath a run.
    """
    _require(os.name == "posix", "the isolated-account lane needs a POSIX host")
    uid = os.getuid() if uid is None else uid
    _require(uid != 0, "run the isolated-account lane as the lane account, not as root")
    trusted = frozenset({0, root_uid})
    root = (root or lane_root()).absolute()
    _require(root == Path(os.path.realpath(root)), "the lane root must not pass through a symlink")
    for ancestor in reversed(root.parents) if check_ancestors else ():
        _not_shared_writable(ancestor, trusted, f"lane ancestor {ancestor}")
    _not_shared_writable(root, trusted, "lane root")
    account = root / "account"
    _not_shared_writable(account, frozenset({uid}), "account directory")
    _require(account.lstat().st_mode & 0o077 == 0, "account directory must be private (0700)")
    extra = {entry.name for entry in account.iterdir()} - _ACCOUNT_ENTRIES - {_STAGING_LINK}
    _require(not extra, "account directory holds unexpected entries: " + ", ".join(sorted(extra)))
    idle = account / "idle"
    _not_shared_writable(idle, frozenset({uid}), "idle home")
    _require(not any(idle.iterdir()), "idle home must stay empty")
    home_link = account / "home"
    _require(home_link.is_symlink(), "account home must be the lane symlink")
    _require(
        Path(passwd_home(uid)).absolute() == home_link,
        "the account's passwd home is not the lane symlink",
    )
    work_root = root / "work"
    _not_shared_writable(work_root, frozenset({uid}), "work root")
    _require(work_root.lstat().st_mode & 0o077 == 0, "work root must be private (0700)")
    tls = root / "tls"
    _not_shared_writable(tls, trusted, "certificate directory")
    cert, key = tls / "github.pem", tls / "github.key"
    for path in (cert, key):
        _require(path.is_file() and not path.is_symlink(), f"missing lane file {path.name}")
    lane = Lane(root, uid, account, home_link, idle, work_root, cert, key, passwd_home)
    with _account_lock(lane):
        _point_home(lane, idle)
    return lane


_XDG_KEYS = ("XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR")


def use_runner_home(lane: Lane, environment: dict[str, str] | None = None) -> Path:
    """Give the runner's own helpers a private home instead of the account's resting one.

    The runner itself runs as the lane account, so its preflight (``omp --version``,
    the native probe) would otherwise write caches into the idle home that every
    later login inherits. Only a case's fixture home may ever be the account home.
    """
    environment = os.environ if environment is None else environment
    _hold_run_lock(lane)  # another live run's home and host slots live in runner-home
    runner_home = lane.work_root / "runner-home"
    if runner_home.is_symlink() or runner_home.exists():
        _require(not runner_home.is_symlink() and runner_home.is_dir(), "runner home must be a plain directory")
        subprocess.run(["rm", "-rf", "--", str(runner_home)], check=True)
    runner_home.mkdir(mode=0o700)
    environment["HOME"] = str(runner_home)
    for key in _XDG_KEYS:
        environment.pop(key, None)
    return runner_home


_RUN_LOCKS: dict[Path, int] = {}


def _hold_run_lock(lane: Lane) -> None:
    """Hold the lane for this process's lifetime, so one run never deletes another's home.

    The runner home also holds the default host-slot directory. A second run that
    reset it would remove the first run's locked slot files and its ``HOME`` tree.
    """
    import fcntl  # POSIX only, like `pwd` above.

    if lane.work_root in _RUN_LOCKS:
        return
    descriptor = os.open(lane.work_root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as error:
        os.close(descriptor)
        raise LaneError("another isolated-account run is using this lane") from error
    _RUN_LOCKS[lane.work_root] = descriptor


@contextlib.contextmanager
def _account_lock(lane: Lane) -> Iterator[None]:
    import fcntl  # POSIX only, like `pwd` above.

    descriptor = os.open(lane.account, os.O_RDONLY | os.O_DIRECTORY)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise LaneError("another isolated-account case holds the lane") from error
        yield
    finally:
        os.close(descriptor)


def _point_home(lane: Lane, target: Path) -> None:
    staging = lane.account / _STAGING_LINK
    with contextlib.suppress(FileNotFoundError):
        staging.unlink()
    os.symlink(target, staging)
    os.replace(staging, lane.home_link)


@contextlib.contextmanager
def bind_home(lane: Lane, target: Path) -> Iterator[dict[str, Any]]:
    """Make the account's passwd home resolve to ``target`` for one case.

    The symlink is swapped atomically and restored to the empty idle directory on
    exit, so no other case and no later login inherits the fixture.
    """
    target = Path(os.path.realpath(target))
    _require(target.is_dir(), "fixture home is missing")
    _require(target.stat().st_uid == lane.uid, "fixture home is not owned by the lane account")
    with _account_lock(lane):
        _point_home(lane, target)
        try:
            resolved = Path(os.path.realpath(lane.passwd_home(lane.uid)))
            _require(resolved == target, "the passwd home does not resolve to the fixture home")
            yield {"passwd_home_is_fixture_home": True, "uid_is_root": lane.uid == 0}
        finally:
            _point_home(lane, lane.idle)


def standin_repository(fixture_root: Path) -> Path:
    return fixture_root / STANDIN_DIRECTORY / PUSH_REPOSITORY


def create_standin_repository(fixture_root: Path) -> Path:
    """An empty bare repository the stand-in serves as ``acme/app``."""
    repository = standin_repository(fixture_root)
    repository.parent.mkdir(parents=True, mode=0o700)
    environment = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "HOME": str(fixture_root),
    }
    for argv in (
        ["git", "init", "--quiet", "--bare", str(repository)],
        ["git", "-C", str(repository), "config", "http.receivepack", "true"],
    ):
        subprocess.run(argv, check=True, env=environment, capture_output=True)
    return repository


def _authorized(header: str | None, user: str, login: str) -> bool:
    if not header or not header.startswith("Basic "):
        return False
    try:
        decoded = base64.b64decode(header[6:], validate=True).decode()
    except (ValueError, UnicodeDecodeError):
        return False
    return decoded == f"{user}:{login}"


def _read_body(handler: http.server.BaseHTTPRequestHandler) -> bytes:
    if handler.headers.get("Transfer-Encoding", "").lower() == "chunked":
        chunks = []
        while True:
            size = int(handler.rfile.readline().split(b";")[0].strip() or b"0", 16)
            if size == 0:
                while handler.rfile.readline() not in (b"\r\n", b"\n", b""):
                    pass
                return b"".join(chunks)
            chunks.append(handler.rfile.read(size))
            handler.rfile.readline()
    length = int(handler.headers.get("Content-Length") or 0)
    return handler.rfile.read(length) if length else b""


class GitHubStandin:
    """Serve one bare repository over smart HTTP(S) as ``https://github.com/acme/app.git``."""

    def __init__(
        self,
        project_root: Path,
        *,
        user: str = PUSH_USER,
        login: str = PUSH_LOGIN,
        host: str = "127.0.0.1",
        port: int = 443,
        tls: tuple[Path, Path] | None = None,
    ) -> None:
        self.project_root = project_root
        self.user = user
        self.login = login
        self.requests: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        standin = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
                return

            def do_GET(self) -> None:
                standin._serve(self, b"")

            def do_POST(self) -> None:
                standin._serve(self, _read_body(self))

        self._server = http.server.ThreadingHTTPServer((host, port), Handler)
        if tls is not None:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(str(tls[0]), str(tls[1]))
            self._server.socket = context.wrap_socket(self._server.socket, server_side=True)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> GitHubStandin:
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    def _record(self, method: str, path: str, status: int, authorized: bool) -> None:
        with self._lock:
            self.requests.append(
                {"method": method, "path": path.split("?", 1)[0], "status": status, "authorized": authorized}
            )

    def _serve(self, handler: http.server.BaseHTTPRequestHandler, body: bytes) -> None:
        path, _, query = handler.path.partition("?")
        authorized = _authorized(handler.headers.get("Authorization"), self.user, self.login)
        if not authorized:
            self._record(handler.command, path, 401, False)
            self._respond(handler, 401, {"WWW-Authenticate": 'Basic realm="GitHub"'}, b"")
            return
        if handler.headers.get("Content-Encoding", "").lower() == "gzip":
            body = gzip.decompress(body)
        environment = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.project_root),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_PROJECT_ROOT": str(self.project_root),
            "GIT_HTTP_EXPORT_ALL": "1",
            "PATH_INFO": path,
            "QUERY_STRING": query,
            "REQUEST_METHOD": handler.command,
            "CONTENT_TYPE": handler.headers.get("Content-Type", ""),
            "CONTENT_LENGTH": str(len(body)),
            "REMOTE_USER": self.user,
            "REMOTE_ADDR": "127.0.0.1",
        }
        if protocol := handler.headers.get("Git-Protocol"):
            environment["GIT_PROTOCOL"] = protocol
        result = subprocess.run(["git", "http-backend"], input=body, env=environment, capture_output=True, check=False)
        head, _, payload = result.stdout.partition(b"\r\n\r\n")
        if not _:
            head, _, payload = result.stdout.partition(b"\n\n")
        status, headers = 200, {}
        for line in head.decode("latin-1").splitlines():
            name, _, value = line.partition(":")
            if name.lower() == "status":
                status = int(value.strip().split()[0])
            elif name:
                headers[name.strip()] = value.strip()
        if result.returncode != 0 and status == 200:
            status = 500
        self._record(handler.command, path, status, True)
        self._respond(handler, status, headers, payload)

    @staticmethod
    def _respond(
        handler: http.server.BaseHTTPRequestHandler, status: int, headers: Mapping[str, str], payload: bytes
    ) -> None:
        handler.send_response(status)
        for name, value in headers.items():
            if name.lower() not in {"content-length", "transfer-encoding"}:
                handler.send_header(name, value)
        handler.send_header("Content-Length", str(len(payload)))
        handler.end_headers()
        handler.wfile.write(payload)


@contextlib.contextmanager
def case_lane(lane: Lane, fixture_root: Path, fixture_home: Path) -> Iterator[dict[str, Any]]:
    """Bind the account home and serve the GitHub stand-in for one case."""
    repository = create_standin_repository(fixture_root)
    with (
        bind_home(lane, fixture_home) as binding,
        GitHubStandin(repository.parent.parent, tls=(lane.tls_cert, lane.tls_key)) as standin,
    ):
        evidence: dict[str, Any] = {"profile": PROFILE, **binding, "standin_requests": standin.requests}
        yield evidence


def _git(repository: Path, *argv: str) -> str | None:
    result = subprocess.run(
        ["git", "-C", str(repository), *argv],
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GIT_CONFIG_NOSYSTEM": "1", "HOME": str(repository)},
        capture_output=True,
        text=True,
        check=False,
    )
    return result.stdout.strip() if result.returncode == 0 else None


def push_checks(fixture_root: Path, workspace: Path, gh_calls: list[tuple[str, ...]] | None) -> dict[str, bool]:
    """Both pushes reached the stand-in, each through its own GitHub CLI helper, and set the upstream.

    The second push publishes a branch the case creates, so it uploads instead of
    finding the remote up to date: the stand-in must hold that branch and the
    original one, both at HEAD.
    """
    branch = _git(workspace, "symbolic-ref", "--short", "HEAD")
    head = _git(workspace, "rev-parse", "HEAD")
    listed = (
        _git(
            standin_repository(fixture_root), "for-each-ref", "--format=%(refname)", f"--points-at={head}", "refs/heads"
        )
        if head
        else None
    )
    received = set((listed or "").split())
    followup = f"refs/heads/{PUSH_FOLLOWUP_BRANCH}"
    calls = gh_calls or []
    token_call = ("auth", "token", "--hostname", PUSH_HOST, "--user", PUSH_USER)
    return {
        "account-push-received": branch == PUSH_FOLLOWUP_BRANCH and followup in received and len(received) >= 2,
        "account-push-upstream-set": bool(branch) and _git(workspace, "config", f"branch.{branch}.remote") == "origin",
        "account-push-helpers-ran": token_call in calls
        and any(call[:2] == ("auth", "git-credential") for call in calls),
    }


PUSH_CHECKS = frozenset({"account-push-received", "account-push-upstream-set", "account-push-helpers-ran"})


def public_evidence(evidence: Mapping[str, Any]) -> dict[str, Any]:
    """Request shapes only: no paths, no headers, no login."""
    return json.loads(json.dumps(dict(evidence)))
