from codex_plugin_scanner.guard.routes import request_handler as daemon_server_module
from tests.dashboard_bundle_support import dashboard_chunk, installed_dashboard_chunks_dir


def test_protect_workspace_starts_local_oauth_connect_flow() -> None:
    fleet_workspace_chunk = dashboard_chunk("fleet-workspace", installed_dashboard_chunks_dir()).read_text(
        encoding="utf-8"
    )

    assert "Starting secure Guard Cloud sign-in" in fleet_workspace_chunk
    assert "Open secure sign-in" in fleet_workspace_chunk
    assert "Guard could not generate a secure sign-in link" in fleet_workspace_chunk


def test_retired_dashboard_route_helpers_are_not_shipped() -> None:
    for obsolete in (
        "_STATIC_DIR",
        "_INDEX_PATH",
        "_ENTRY_PATH",
        "_DASHBOARD_CSP",
        "_ROOT_STATIC_FILES",
        "_is_public_static_path",
        "_dashboard_session_signature",
        "_decode_dashboard_session_payload",
        "_LOCAL_DASHBOARD_SESSION_REFRESH_GRACE_SECONDS",
        "_parse_iso_timestamp",
    ):
        assert not hasattr(daemon_server_module, obsolete), obsolete
