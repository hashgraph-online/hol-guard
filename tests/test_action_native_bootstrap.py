"""Exercise the exact-version Marketplace bootstrap without network or credentials."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import subprocess
import zipfile
from email.message import Message
from pathlib import Path
from typing import TypedDict, cast
from urllib.error import HTTPError
from urllib.request import Request

import pytest
import yaml
from codex_plugin_scanner import action_native_bootstrap as bootstrap
from codex_plugin_scanner.guard.cli import native_wheel_sources as sources
from codex_plugin_scanner.guard.cli import update_native_wheel as native
from codex_plugin_scanner.guard.mdm.network import ManagedNetworkError
from codex_plugin_scanner.version import __version__

VERSION = __version__
TAG = "manylinux_2_17_x86_64"
WHEEL = f"hol_guard-{VERSION}-py3-none-{TAG}.whl"
RECORD = f"hol_guard-{VERSION}.dist-info/RECORD"
PAYLOAD = "codex_plugin_scanner/_native/hol-guard-runtime"
RUNTIME = b"inert runtime fixture; never executed"
RELEASE = sources.release_url(VERSION, WHEEL)
CDN = "https://release-assets.githubusercontent.com/fixture"


@pytest.fixture
def wheels(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, bytes, Path]:
    binary = io.BytesIO()
    payload_hash = base64.urlsafe_b64encode(hashlib.sha256(RUNTIME).digest()).rstrip(b"=").decode()
    with zipfile.ZipFile(binary, "w") as archive:
        archive.writestr(PAYLOAD, RUNTIME)
        archive.writestr(RECORD, f"{PAYLOAD},sha256={payload_hash},{len(RUNTIME)}\n")
    native_bytes = binary.getvalue()
    pure = tmp_path / f"hol_guard-{VERSION}-py3-none-any.whl"
    with zipfile.ZipFile(pure, "w") as archive:
        archive.writestr(
            sources.NATIVE_WHEEL_MANIFEST_MEMBER,
            json.dumps(
                {
                    "schema": sources.NATIVE_WHEEL_MANIFEST_SCHEMA,
                    "version": VERSION,
                    "wheels": {WHEEL: hashlib.sha256(native_bytes).hexdigest()},
                }
            ),
        )
    root = tmp_path / "site-packages"
    (root / RECORD).parent.mkdir(parents=True)
    _ = (root / RECORD).write_text(f"{RECORD},,\n", encoding="utf-8")
    runtime = root / PAYLOAD
    monkeypatch.setattr(native, "_bundled_runtime_candidate", lambda: runtime)
    monkeypatch.setattr(native, "_platform_tags", lambda: [TAG])
    monkeypatch.setattr(bootstrap, "runtime_offers", lambda *_args, **_kwargs: runtime.is_file())

    def no_discovery(*_args: object, **_kwargs: object) -> None:
        pytest.fail("Action must use the archived manifest without remote discovery")

    monkeypatch.setattr(native, "published_native_digests", no_discovery)
    return pure, native_bytes, runtime


@pytest.mark.parametrize(
    ("outcome", "expected_urls"),
    [
        ("direct", [RELEASE]),
        ("redirect", [RELEASE, CDN]),
        ("wrong_host", [RELEASE]),
        ("double_redirect", [RELEASE, CDN]),
        ("digest_mismatch", [RELEASE]),
        ("unpublished", [RELEASE]),
        ("managed_denial", [RELEASE]),
    ],
)
def test_verified_payload_is_installed_atomically_or_native_setup_fails(
    outcome: str, expected_urls: list[str], wheels: tuple[Path, bytes, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    pure, payload, runtime = wheels
    observed: list[str] = []

    def fake_http(request: Request, *, timeout: float, allow_redirects: bool) -> io.BytesIO:
        assert timeout > 0
        assert not allow_redirects
        assert "Authorization" not in dict(request.header_items())
        observed.append(request.full_url)
        if outcome in {"redirect", "wrong_host", "double_redirect"} and (
            request.full_url == RELEASE or outcome == "double_redirect"
        ):
            headers = Message()
            headers["Location"] = "https://example.invalid/fixture" if outcome == "wrong_host" else CDN
            raise HTTPError(request.full_url, 302, "fixture redirect", headers, io.BytesIO())
        if outcome == "unpublished":
            raise HTTPError(request.full_url, 404, "fixture absent", Message(), io.BytesIO())
        if outcome == "managed_denial":
            raise ManagedNetworkError("fixture denied")
        return io.BytesIO(b"not the pinned bytes" if outcome == "digest_mismatch" else payload)

    monkeypatch.setattr(bootstrap, "managed_urlopen", fake_http)
    success = outcome in {"direct", "redirect"}
    assert bootstrap.install_action_runtime(pure, VERSION, {}) is success
    assert observed == expected_urls
    if success:
        assert runtime.read_bytes() == RUNTIME
        assert PAYLOAD in (runtime.parents[2] / RECORD).read_text(encoding="utf-8")
    else:
        assert not runtime.exists()
        assert (runtime.parents[2] / RECORD).read_text(encoding="utf-8") == f"{RECORD},,\n"


@pytest.mark.parametrize(
    "failure",
    ["absent_manifest", "wrong_version", "alpha", "unsupported", "already_present", "pip_no_index", "uv_offline"],
)
def test_no_network_when_provisioning_is_inapplicable(
    failure: str, wheels: tuple[Path, bytes, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    pure, _, runtime = wheels
    version = VERSION
    environ: dict[str, str] = {}

    def no_network(*_args: object, **_kwargs: object) -> None:
        pytest.fail("inapplicable setup reached the network")

    monkeypatch.setattr(bootstrap, "managed_urlopen", no_network)
    if failure == "already_present":
        runtime.parent.mkdir(parents=True)
        _ = runtime.write_bytes(RUNTIME)
    elif failure == "absent_manifest":
        with zipfile.ZipFile(pure, "w"):
            pass
    elif failure == "wrong_version":
        version = "1.0.0"
    elif failure == "alpha":
        version = "1.0.0a2"
        monkeypatch.setattr(bootstrap, "__version__", version)
    elif failure == "unsupported":
        monkeypatch.setattr(native, "_platform_tags", lambda: ["linux_armv7l"])
    else:
        environ[failure.upper()] = "true"
    assert bootstrap.install_action_runtime(pure, version, environ) is (failure == "already_present")


class _ActionRuns(TypedDict):
    steps: list[dict[str, str]]


class _Action(TypedDict):
    runs: _ActionRuns


def _action_steps() -> list[dict[str, str]]:
    action = cast(
        _Action,
        yaml.safe_load((Path(__file__).resolve().parents[1] / "action" / "action.yml").read_text(encoding="utf-8")),
    )
    return action["runs"]["steps"]


def test_action_setup_runs_only_once_after_verified_pypi_install() -> None:
    steps = _action_steps()
    install = next(step["run"] for step in steps if step["name"] == "Install scanner")
    _ = subprocess.run(["bash", "-n"], input=install, text=True, check=True)
    bootstrap_call = install.index("action_native_bootstrap")
    assert install.index('elif [ "$INSTALL_SOURCE" = "pypi" ]') < bootstrap_call
    assert install.index('"$ACTUAL_GUARD_SHA256" != "$EXPECTED_GUARD_SHA256"') < bootstrap_call
    assert install.rindex("pypi_attestations verify pypi") < bootstrap_call
    assert install.index('pip install --no-deps "$WHEEL_PATH"') < bootstrap_call
    assert "scan|lint|submit|verify)" in install
    assert sum(step.get("run", "").count("action_native_bootstrap") for step in steps) == 1
    assert not any("ci_report_native_bootstrap" in step.get("run", "") for step in steps)


@pytest.mark.parametrize("has_setup", [False, True])
def test_action_uses_only_setup_shipped_in_the_verified_wheel(tmp_path: Path, has_setup: bool) -> None:
    wheel = tmp_path / "sample core.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr("codex_plugin_scanner/__init__.py", "")
        if has_setup:
            archive.writestr("codex_plugin_scanner/action_native_bootstrap.py", "")

    install = next(step["run"] for step in _action_steps() if step["name"] == "Install scanner")
    start = install.index('case "$MODE" in')
    setup = install[start : install.index("esac", start) + 4]
    # Exercise the real wheel inspection without downloading the optional payload.
    script = """
    MODE=scan
    GUARD_WHEEL_PATH=$1
    SCANNER_VERSION=1.0.0
    python3() {
        if [ "$2" = -m ]; then printf '%s\\n' "$@"; else command python3 "$@"; fi
    }
    """
    result = subprocess.run(
        ["bash", "-eu", "-s", "--", str(wheel)], input=script + setup, text=True, capture_output=True, check=True
    )
    assert not result.stderr
    if has_setup:
        assert result.stdout.splitlines() == [
            "-I",
            "-m",
            "codex_plugin_scanner.action_native_bootstrap",
            str(wheel),
            "1.0.0",
        ]
    else:
        assert "no native setup module" in result.stdout
