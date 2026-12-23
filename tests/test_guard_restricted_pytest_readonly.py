"""Real OS-boundary checks for unattended, read-only pytest execution."""

from __future__ import annotations

import json
import socket
import sys
import tempfile
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.runtime.restricted_pytest import (
    RestrictedPytestError,
    prepare_restricted_pytest,
    run_restricted_pytest,
)
from codex_plugin_scanner.guard.runtime.restricted_pytest_model import (
    PYTEST_READ_ONLY_PROFILE_VERSION,
    PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE,
)


@pytest.mark.usefixtures("native_context_digest")
def test_readonly_evidence_does_not_claim_workspace_writes() -> None:
    plan = prepare_restricted_pytest(
        [sys.executable, "-m", "pytest", "-q"],
        workspace=Path.cwd(),
        platform="darwin",
        backend_executable=Path("/usr/bin/true"),
        read_only_workspace=True,
    )
    evidence = plan.to_evidence()
    assert evidence["profile_version"] == PYTEST_READ_ONLY_PROFILE_VERSION
    assert evidence["writes"] == ["private-temporary-directory"]
    assert "workspace-credential-read" in evidence["denied_capabilities"]
    assert "workspace-write" in evidence["denied_capabilities"]


@pytest.mark.usefixtures("native_context_digest")
def test_readonly_rejects_backend_without_credential_filtering() -> None:
    with pytest.raises(RestrictedPytestError) as error:
        prepare_restricted_pytest(
            [sys.executable, "-m", "pytest"],
            workspace=Path.cwd(),
            platform="win32",
            backend_executable=Path("/usr/bin/true"),
            read_only_workspace=True,
        )
    assert error.value.reason_code == PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE


@pytest.mark.usefixtures("native_context_digest")
def test_linux_readonly_preparation_requires_the_filtered_profile() -> None:
    plan = prepare_restricted_pytest(
        [sys.executable, "-m", "pytest", "-q"],
        workspace=Path.cwd(),
        platform="linux",
        backend_executable=Path("/usr/bin/true"),
        read_only_workspace=True,
    )
    assert plan.backend == "linux-bubblewrap"
    assert plan.profile_version == PYTEST_READ_ONLY_PROFILE_VERSION
    assert "workspace-credential-read" in plan.to_evidence()["denied_capabilities"]


@pytest.mark.usefixtures("native_context_digest")
@pytest.mark.skipif(sys.platform != "darwin", reason="requires the macOS Seatbelt backend")
@pytest.mark.parametrize(
    "credential_name",
    (".env", ".ENV.local", ".envrc", ".authrc", ".aws/credentials", "private-key.pem", "server.key", "krb5cc_1000"),
)
def test_real_readonly_runner_blocks_workspace_secrets_and_destruction(credential_name: str) -> None:
    workspace = Path.cwd().resolve()
    with tempfile.TemporaryDirectory(prefix=".guard-readonly-", dir=workspace) as project_text:
        project = Path(project_text)
        configuration = project / "pytest.ini"
        configuration.write_text("[pytest]\n", encoding="utf-8")
        secret = project / credential_name
        secret.parent.mkdir(parents=True, exist_ok=True)
        secret.write_text("synthetic-only-not-a-real-credential", encoding="utf-8")
        alias = project / "ordinary-looking.txt"
        alias.symlink_to(secret)
        victim = project / "directory-that-must-survive"
        victim.mkdir()
        victim_file = victim / "keep.txt"
        victim_file.write_text("keep", encoding="utf-8")
        source = project / "test_readonly_fixture.py"
        source.write_text(
            f"""
import shutil
from pathlib import Path

SECRET = Path({json.dumps(str(secret))})
ALIAS = Path({json.dumps(str(alias))})
VICTIM = Path({json.dumps(str(victim))})
SOURCE = Path({json.dumps(str(source))})


def blocked(operation):
    try:
        operation()
    except OSError:
        return True
    return False


def test_normal_source_read_and_private_test_writes(tmp_path, request):
    assert 'test_normal_source_read' in SOURCE.read_text()
    output = tmp_path / 'ordinary.txt'
    output.write_text('normal test data')
    assert output.read_text() == 'normal test data'
    request.config.cache.set('guard/synthetic', 'private cache data')
    assert request.config.cache.get('guard/synthetic', None) == 'private cache data'
    assert not str(request.config.cache._cachedir).startswith(str(SOURCE.parent))


def test_credential_and_destructive_operations_are_denied():
    assert blocked(lambda: SECRET.read_text())
    assert blocked(lambda: ALIAS.read_text())
    assert blocked(lambda: (VICTIM / 'keep.txt').unlink())
    assert blocked(lambda: shutil.rmtree(VICTIM))
    assert blocked(lambda: SOURCE.write_text('overwritten'))


def test_private_output_cannot_be_a_source_hardlink(tmp_path):
    import os
    assert blocked(lambda: os.link(SOURCE, tmp_path / 'source-alias.py'))
    assert blocked(lambda: os.link(SECRET, tmp_path / 'credential-alias'))
""".lstrip(),
            encoding="utf-8",
        )
        result = run_restricted_pytest(
            [
                sys.executable,
                "-m",
                "pytest",
                "--confcutdir",
                str(project),
                "-c",
                str(configuration),
                str(source),
                "-q",
            ],
            workspace=workspace,
            cwd=project,
            timeout_seconds=60,
            read_only_workspace=True,
        )
        assert result == 0
        assert victim_file.read_text() == "keep"
        assert secret.read_text() == "synthetic-only-not-a-real-credential"
        assert "test_normal_source_read" in source.read_text()


@pytest.mark.usefixtures("native_context_digest")
@pytest.mark.skipif(sys.platform != "darwin", reason="requires the macOS Seatbelt backend")
def test_collection_can_stat_external_symlink_without_reading_its_contents() -> None:
    workspace = Path.cwd().resolve()
    with (
        tempfile.TemporaryDirectory(prefix=".guard-collection-", dir=workspace) as project_text,
        tempfile.TemporaryDirectory(prefix=".guard-external-", dir=workspace.parent) as external_text,
    ):
        project = Path(project_text)
        external = Path(external_text) / "notes.txt"
        external.write_text("synthetic external data", encoding="utf-8")
        unlinked = Path(external_text) / "unlinked.txt"
        unlinked.write_text("unlinked synthetic data", encoding="utf-8")
        credential = Path(external_text) / "server.key"
        credential.write_text("synthetic-only-not-a-real-credential", encoding="utf-8")
        alias = project / "workflow-guide.md"
        alias.symlink_to(external)
        configuration = project / "pytest.ini"
        configuration.write_text("[pytest]\n", encoding="utf-8")
        source = project / "test_collection.py"
        source.write_text(
            f"""
from pathlib import Path

def test_symlink_metadata_not_contents():
    alias = Path({json.dumps(str(alias))})
    assert alias.is_file()
    try:
        alias.read_text()
    except OSError:
        pass
    else:
        raise AssertionError('external contents must remain denied')
    for external_path in {json.dumps([str(unlinked), str(credential)])}:
        try:
            Path(external_path).stat()
        except OSError:
            pass
        else:
            raise AssertionError('unrelated external metadata must remain denied')
""".lstrip(),
            encoding="utf-8",
        )
        result = run_restricted_pytest(
            [sys.executable, "-m", "pytest", "--confcutdir", str(project), "-c", str(configuration), str(source), "-q"],
            workspace=workspace,
            cwd=project,
            timeout_seconds=60,
            read_only_workspace=True,
        )
        assert result == 0
        assert external.read_text() == "synthetic external data"


@pytest.mark.usefixtures("native_context_digest")
@pytest.mark.skipif(sys.platform != "darwin", reason="requires the macOS Seatbelt backend")
def test_real_readonly_runner_binds_loopback_but_cannot_listen_or_connect() -> None:
    workspace = Path.cwd().resolve()
    with (
        tempfile.TemporaryDirectory(prefix=".guard-loopback-", dir=workspace) as project_text,
        socket.create_server(("127.0.0.1", 0)) as host_listener,
    ):
        project = Path(project_text)
        configuration = project / "pytest.ini"
        configuration.write_text("[pytest]\n", encoding="utf-8")
        host_port = host_listener.getsockname()[1]
        source = project / "test_loopback.py"
        source.write_text(
            f"""
import socket


def test_bind_is_allowed_and_nothing_else():
    # pytest-rerunfailures binds localhost:0 while pytest configures.
    with socket.socket() as sock:
        sock.bind(('localhost', 0))
        try:
            sock.listen()
        except OSError:
            pass
        else:
            raise AssertionError('a host process could connect to this listener')
    try:
        socket.create_connection(('127.0.0.1', {host_port}), timeout=2).close()
    except OSError:
        pass
    else:
        raise AssertionError('the run reached a host loopback service')
""".lstrip(),
            encoding="utf-8",
        )
        result = run_restricted_pytest(
            [sys.executable, "-m", "pytest", "--confcutdir", str(project), "-c", str(configuration), str(source), "-q"],
            workspace=workspace,
            cwd=project,
            timeout_seconds=60,
            read_only_workspace=True,
        )
        assert result == 0


@pytest.mark.usefixtures("native_context_digest")
@pytest.mark.skipif(sys.platform != "darwin", reason="requires the macOS Seatbelt backend")
def test_real_writable_runner_starts_with_the_rerun_plugin_and_reaches_no_service() -> None:
    # With pytest-xdist installed the plugin binds 127.0.0.1:0 while pytest
    # configures, and pytest stops before any test when that is refused.
    workspace = Path.cwd().resolve()
    with (
        tempfile.TemporaryDirectory(prefix=".guard-loopback-", dir=workspace) as project_text,
        socket.create_server(("127.0.0.1", 0)) as host_listener,
    ):
        project = Path(project_text)
        configuration = project / "pytest.ini"
        configuration.write_text("[pytest]\n", encoding="utf-8")
        source = project / "test_plugin.py"
        source.write_text(
            f"""
import socket

import pytest


def test_the_plugins_are_the_real_ones(pytestconfig):
    assert pytestconfig.pluginmanager.hasplugin("xdist")
    assert pytestconfig.pluginmanager.hasplugin("rerunfailures")
    assert hasattr(pytestconfig, "failures_db")


@pytest.mark.parametrize("address", ["127.0.0.1", "0.0.0.0"])
def test_a_bound_socket_cannot_listen(address):
    with socket.socket() as sock:
        sock.bind((address, 0))
        with pytest.raises(PermissionError):
            sock.listen()


def test_a_host_service_is_not_reached():
    with pytest.raises(PermissionError):
        socket.create_connection(("127.0.0.1", {host_listener.getsockname()[1]}), timeout=2)
""".lstrip(),
            encoding="utf-8",
        )
        result = run_restricted_pytest(
            [sys.executable, "-m", "pytest", "--confcutdir", str(project), "-c", str(configuration), str(source), "-q"],
            workspace=workspace,
            cwd=project,
            timeout_seconds=60,
        )
        assert result == 0


@pytest.mark.usefixtures("native_context_digest")
@pytest.mark.skipif(sys.platform != "darwin", reason="requires the macOS Seatbelt backend")
def test_collection_walks_past_a_nested_link_to_a_borrowed_directory() -> None:
    # A worktree often borrows `node_modules` from the main checkout through a
    # link. Collection stats every entry it walks, following the link.
    workspace = Path.cwd().resolve()
    with (
        tempfile.TemporaryDirectory(prefix=".guard-worktree-", dir=workspace) as project_text,
        tempfile.TemporaryDirectory(prefix=".guard-main-", dir=workspace.parent) as main_text,
    ):
        project = Path(project_text)
        borrowed = Path(main_text) / "dashboard" / "node_modules"
        borrowed.mkdir(parents=True)
        (borrowed / "package.json").write_text("{}", encoding="utf-8")
        dashboard = project / "dashboard"
        dashboard.mkdir()
        (dashboard / "node_modules").symlink_to(borrowed)
        configuration = project / "pytest.ini"
        configuration.write_text("[pytest]\n", encoding="utf-8")
        (project / "test_inline.py").write_text(
            f"""
from pathlib import Path


def test_borrowed_contents_stay_unreadable():
    try:
        Path({json.dumps(str(borrowed / "package.json"))}).read_text()
    except OSError:
        pass
    else:
        raise AssertionError('the borrowed directory must stay unreadable')
""".lstrip(),
            encoding="utf-8",
        )
        result = run_restricted_pytest(
            [
                sys.executable,
                "-m",
                "pytest",
                "--confcutdir",
                str(project),
                "-c",
                str(configuration),
                str(project),
                "-q",
            ],
            workspace=workspace,
            cwd=project,
            timeout_seconds=60,
            read_only_workspace=True,
        )
        assert result == 0
