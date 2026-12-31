"""Guard OAuth connect helpers for browser and device-code flows."""

from __future__ import annotations

import http.server
import json
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import NoReturn, TypedDict

from typing_extensions import Unpack

from ...version import __version__
from ..browser_opener import open_browser_url
from ..dpop_key_binding import signed_dpop_proof
from ..mdm.network import managed_urlopen
from ..native_guard_config import cluster_access_enabled
from ..native_guard_store import NativeGuardStoreUnavailable, unavailable_outbox_status
from ..native_policy_bundle import PolicyBundleNativeError, PolicyBundleNativeUnavailableError
from ..native_runner_authority import NativeRunnerAuthorityError
from ..oauth_token_claims import oauth_access_token_expires_at, oauth_token_identity
from ..package_firewall_defaults import extract_cloud_user_profile as _extract_cloud_user_profile
from ..package_firewall_entitlement import (
    build_oauth_package_firewall_entitlement,
    reconcile_connect_state_with_oauth_entitlement,
)
from ..portable_command import portable_command_payload
from ..runtime.runner import prepare_guard_cloud_connect_authorization
from ..store import GuardStore
from ..store_connect import build_connect_state_response
from .commands_parser_constants import DEFAULT_GUARD_CONNECT_URL
from .commands_parser_constants import DEFAULT_GUARD_SYNC_URL as DEFAULT_GUARD_SYNC_URL
from .connect_cloud_actions import (
    CloudActionsConnectReport,
    connect_status_cloud_actions,
    parse_cloud_actions_connect_report,
    record_connect_cloud_actions,
)
from .oauth_client import (
    GuardDpopKeyMaterial,
    GuardOAuthClientConfig,
    build_pkce_s256_challenge,
    generate_dpop_key_pair,
    generate_pkce_verifier,
    guard_api_base_path,
    resolve_guard_oauth_client_config,
)
from .oauth_credential_persistence import OAuthCredentialUpdateParams, persist_oauth_local_credentials

DEFAULT_GUARD_DEVICE_SCOPES = (
    "guard:runtime.sync",
    "guard:receipt.write",
    "guard:runtime.session.write",
    "guard:insights.share",
    "guard:offline_access",
)
CI_SAFE_GUARD_DEVICE_SCOPES = (
    "guard:runtime.sync",
    "guard:offline_access",
)
CONNECT_COMMAND = "hol-guard connect"
CONNECT_STATUS_COMMAND = "hol-guard connect status"
CONNECT_REPAIR_COMMAND = "hol-guard connect repair"
CONNECT_SYNC_AUTH_CONTEXT_KEY = "_guard_sync_auth_context"
DEVICE_CODE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code"
DEVICE_CODE_SLOW_DOWN_SECONDS = 5
DEVICE_CODE_TRANSIENT_MAX_INTERVAL_SECONDS = 60
# How many fresh device codes HOL Guard requests after Guard Cloud's approval answer is lost.
DEVICE_CODE_LOST_APPROVAL_RESTARTS = 1
HEADLESS_RUNTIME_ID = "hol-guard"
HEADLESS_RUNTIME_LABEL = "HOL Guard CLI"
_GUARD_OAUTH_USER_AGENT = f"hol-guard/{__version__}"
_LOOPBACK_REDIRECT_PATH = "/oauth/callback"
_SELF_REVOKE_PATH = "/api/guard/oauth/revoke/self"


def _guard_oauth_request_headers(*, dpop: str | None = None) -> dict[str, str]:
    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
        "User-Agent": _GUARD_OAUTH_USER_AGENT,
    }
    if dpop is not None:
        headers["DPoP"] = dpop
    return headers


_LOOPBACK_HOSTS = ("127.0.0.1", "::1")
_LOOPBACK_PORT_MIN = 49152
_LOOPBACK_PORT_MAX = 65535


@dataclass(frozen=True)
class GuardOAuthLoopbackCallback:
    code: str | None
    state: str
    error: str | None = None
    error_description: str | None = None


class GuardOAuthTargetBinding(TypedDict):
    machine_id: str | None
    device_id: str | None


@dataclass(frozen=True)
class GuardOAuthTokenExchangeResult:
    access_token: str
    refresh_token: str | None
    expires_in: int
    scope: str
    token_type: str
    grant_id: str | None
    machine_id: str | None
    supply_chain_entitlement: dict[str, object] | None
    workspace_id: str | None
    device_id: str | None = None
    cloud_user_profile: dict[str, str] | None = None
    access_token_expires_at: str | None = None
    cloud_actions: CloudActionsConnectReport | None = None

    def __post_init__(self) -> None:
        if self.access_token_expires_at is not None:
            return
        try:
            expires_at = oauth_access_token_expires_at(
                self.access_token,
                expires_in=self.expires_in,
                now=datetime.now(timezone.utc),
            )
        except (NativeRunnerAuthorityError, OSError):
            # No saved expiry only means the token is refreshed before reuse.
            expires_at = None
        object.__setattr__(self, "access_token_expires_at", expires_at)

    def target_binding(self, *, machine_fallback: str | None = None) -> GuardOAuthTargetBinding:
        return {
            "machine_id": self.machine_id or machine_fallback,
            "device_id": self.device_id,
        }


@dataclass
class GuardOAuthBrowserSession:
    authorize_url: str
    redirect_uri: str
    pkce_verifier: str
    state: str
    dpop_key_material: GuardDpopKeyMaterial
    _server: http.server.ThreadingHTTPServer
    _thread: threading.Thread
    _callback_ready: threading.Event
    _callback: GuardOAuthLoopbackCallback | None = None

    def wait_for_callback(self, timeout_seconds: float) -> GuardOAuthLoopbackCallback:
        if timeout_seconds <= 0:
            raise TimeoutError("Guard OAuth browser callback timed out.")
        if not self._callback_ready.wait(timeout_seconds):
            raise TimeoutError("Guard OAuth browser callback timed out.")
        callback = self._callback or getattr(self._server, "guard_callback", None)
        if callback is None:
            raise TimeoutError("Guard OAuth browser callback timed out.")
        if callback.error is not None:
            description = callback.error_description or callback.error
            raise RuntimeError(f"Guard OAuth authorization was denied: {description}")
        return callback

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)


def _read_nested_string(payload: dict[str, object], *path: str) -> str | None:
    current: object = payload
    for segment in path:
        if not isinstance(current, dict):
            return None
        current = current.get(segment)
    return current if isinstance(current, str) and current else None


def _int_payload_value(payload: dict[str, object], key: str, default: int) -> int:
    value = payload.get(key)
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return default
    return default


def _sign_dpop_proof(
    *,
    token_endpoint: str,
    dpop_key_material: GuardDpopKeyMaterial,
    now: datetime,
    nonce: str | None = None,
    access_token: str | None = None,
) -> str:
    # The native errors subclass ValueError, which connect reports as bad input;
    # a signing failure is operational, so it leaves here as a RuntimeError.
    try:
        return signed_dpop_proof(
            private_key_pem=dpop_key_material.private_key_pem,
            algorithm=dpop_key_material.algorithm,
            public_jwk=dpop_key_material.public_jwk,
            request_url=token_endpoint,
            method="POST",
            issued_at=int(now.timestamp()),
            access_token=access_token,
            nonce=nonce,
        )
    except PolicyBundleNativeUnavailableError as exc:
        raise RuntimeError("Guard could not sign the Guard Cloud request. Try again shortly.") from exc
    except PolicyBundleNativeError as exc:
        raise RuntimeError("Guard Cloud authorization key is invalid. Reconnect Guard Cloud.") from exc


def _oauth_response_header_value(response: object, header_name: str) -> str | None:
    headers = getattr(response, "headers", None)
    if headers is None:
        return None
    value = headers.get(header_name)
    if value is None:
        header_items = getattr(headers, "items", None)
        if callable(header_items):
            target_header = header_name.lower()
            items = header_items()
            if isinstance(items, Iterable):
                for header_item in items:
                    if not isinstance(header_item, tuple) or len(header_item) != 2:
                        continue
                    current_name, current_value = header_item
                    if isinstance(current_name, str) and current_name.lower() == target_header:
                        value = current_value
                        break
    if not isinstance(value, str):
        return None
    normalized_value = value.strip()
    return normalized_value or None


def _oauth_dpop_nonce_from_http_error(
    error: urllib.error.HTTPError,
    payload: object,
) -> str | None:
    if error.code not in {400, 401}:
        return None
    nonce = _oauth_response_header_value(error, "DPoP-Nonce")
    if nonce is None:
        return None
    if isinstance(payload, dict):
        oauth_error = str(payload.get("error") or "").strip()
        if oauth_error and oauth_error not in {"use_dpop_nonce", "invalid_dpop_proof"}:
            return None
    return nonce


def _build_browser_authorize_url(
    *,
    authorize_endpoint: str,
    client_id: str,
    redirect_uri: str,
    state: str,
    code_challenge: str,
    machine_id: str,
    machine_label: str,
    cloud_workspace_id: str | None = None,
    cloud_actions_declined: bool = False,
    network_enrollment: bool = False,
) -> str:
    params: dict[str, str] = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "state": state,
        "scope": " ".join(DEFAULT_GUARD_DEVICE_SCOPES),
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "requested_machine_id": machine_id,
        "requested_machine_label": machine_label,
        "requested_runtime_id": "hol-guard",
        "requested_runtime_label": "HOL Guard CLI",
    }
    if cloud_workspace_id is not None:
        params["workspace_id"] = cloud_workspace_id
    if cloud_actions_declined:
        params["cloud_actions"] = "off"
    if network_enrollment and client_id == "guard-local-daemon":
        params["network_enrollment"] = "on"
    query = urllib.parse.urlencode(params)
    return f"{authorize_endpoint}?{query}"


def start_guard_loopback_callback_listener(
    *,
    expected_state: str,
    authorize_url: str | None = None,
    client_id: str | None = None,
    machine_id: str | None = None,
    machine_label: str | None = None,
    dpop_key_material: GuardDpopKeyMaterial | None = None,
    pkce_verifier: str | None = None,
) -> GuardOAuthBrowserSession:
    callback_ready = threading.Event()

    class _CallbackServer(http.server.ThreadingHTTPServer):
        allow_reuse_address = False
        guard_callback: GuardOAuthLoopbackCallback | None = None

    class _CallbackHandler(http.server.BaseHTTPRequestHandler):
        def _callback_server(self) -> _CallbackServer:
            if not isinstance(self.server, _CallbackServer):
                raise RuntimeError("Guard OAuth callback server is unavailable.")
            return self.server

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path != _LOOPBACK_REDIRECT_PATH:
                self.send_error(404)
                return
            params = urllib.parse.parse_qs(parsed.query)
            state = str(params.get("state", [""])[0] or "")
            code = str(params.get("code", [""])[0] or "")
            error = str(params.get("error", [""])[0] or "")
            error_description = str(params.get("error_description", [""])[0] or "")
            if state != expected_state:
                self.send_response(400)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"Guard OAuth state mismatch.")
                return
            if error:
                self._callback_server().guard_callback = GuardOAuthLoopbackCallback(
                    code=None,
                    state=state,
                    error=error,
                    error_description=error_description or None,
                )
                callback_ready.set()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"HOL Guard authorization was denied. Return to your terminal.")
                return
            if not code:
                self.send_response(400)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"Guard OAuth callback is missing the authorization code.")
                return
            self._callback_server().guard_callback = GuardOAuthLoopbackCallback(code=code, state=state)
            callback_ready.set()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"HOL Guard connected. Return to your terminal.")

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    for host in _LOOPBACK_HOSTS:
        for _ in range(20):
            port = secrets.randbelow(_LOOPBACK_PORT_MAX - _LOOPBACK_PORT_MIN + 1) + _LOOPBACK_PORT_MIN
            try:
                server = _CallbackServer((host, port), _CallbackHandler)
            except OSError:
                continue
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            formatted_host = f"[{host}]" if ":" in host else host
            redirect_uri = f"http://{formatted_host}:{port}{_LOOPBACK_REDIRECT_PATH}"
            return GuardOAuthBrowserSession(
                authorize_url=authorize_url or "",
                redirect_uri=redirect_uri,
                pkce_verifier=pkce_verifier or "",
                state=expected_state,
                dpop_key_material=dpop_key_material or generate_dpop_key_pair(),
                _server=server,
                _thread=thread,
                _callback_ready=callback_ready,
            )
    raise RuntimeError("Guard OAuth loopback callback listener could not bind a random high port.")


def start_guard_browser_session(
    *,
    connect_url: str,
    machine_id: str,
    machine_label: str,
    cloud_workspace_id: str | None = None,
    cloud_actions_declined: bool = False,
    network_enrollment: bool = False,
) -> GuardOAuthBrowserSession:
    _, allowed_origin = resolve_connect_url(connect_url)
    client = resolve_guard_oauth_client_config(allowed_origin)
    pkce_verifier = generate_pkce_verifier()
    state = secrets.token_urlsafe(32)
    dpop_key_material = generate_dpop_key_pair()
    session = start_guard_loopback_callback_listener(
        expected_state=state,
        client_id=client.client_id,
        machine_id=machine_id,
        machine_label=machine_label,
        dpop_key_material=dpop_key_material,
        pkce_verifier=pkce_verifier,
    )
    authorize_url = _build_browser_authorize_url(
        authorize_endpoint=client.authorize_endpoint,
        client_id=client.client_id,
        redirect_uri=session.redirect_uri,
        state=state,
        code_challenge=build_pkce_s256_challenge(pkce_verifier),
        machine_id=machine_id,
        machine_label=machine_label,
        cloud_workspace_id=cloud_workspace_id,
        cloud_actions_declined=cloud_actions_declined,
        network_enrollment=network_enrollment,
    )
    session.authorize_url = authorize_url
    session.pkce_verifier = pkce_verifier
    return session


def resolve_connect_url(connect_url: str) -> tuple[str, str]:
    parsed = urllib.parse.urlparse(connect_url.strip() or DEFAULT_GUARD_CONNECT_URL)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("Guard connect URL must be an absolute http(s) URL.")
    path = parsed.path or "/guard/connect"
    normalized_url = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, path, parsed.query, ""))
    allowed_origin = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))
    return normalized_url, allowed_origin


def _oauth_sync_url_from_issuer(issuer: str) -> str:
    oauth_client = resolve_guard_oauth_client_config(issuer)
    prefix = guard_api_base_path(issuer)
    return f"{oauth_client.issuer}{prefix}/api/guard/receipts/sync"


def _build_sync_auth_context(
    *,
    access_token: str,
    dpop_key_material: GuardDpopKeyMaterial,
    sync_url: str,
) -> dict[str, object]:
    return {
        "access_token": access_token,
        "dpop_key_material": dpop_key_material,
        "sync_url": sync_url,
    }


def build_device_authorization_request_body(
    *,
    machine_id: str,
    machine_label: str,
    machine_location_label: str | None = None,
    runtime_id: str,
    runtime_label: str,
    client_id: str,
    scopes: tuple[str, ...] = DEFAULT_GUARD_DEVICE_SCOPES,
    cloud_actions_declined: bool = False,
) -> str:
    payload = {
        "client_id": client_id,
        "scope": " ".join(scopes),
        "requested_machine_id": machine_id,
        "requested_machine_label": machine_label,
        "requested_runtime_id": runtime_id,
        "requested_runtime_label": runtime_label,
    }
    if isinstance(machine_location_label, str) and machine_location_label.strip():
        payload["requested_machine_location_label"] = machine_location_label.strip()
    if cloud_actions_declined:
        payload["cloud_actions"] = "off"
    if "guard:cluster.inbox" in scopes:
        payload["network_enrollment"] = "on"
    return urllib.parse.urlencode(payload)


def resolve_machine_location_label() -> str | None:
    tzinfo = datetime.now().astimezone().tzinfo
    timezone_key = getattr(tzinfo, "key", None)
    if isinstance(timezone_key, str) and timezone_key.strip():
        return timezone_key.strip()
    timezone_name = datetime.now().astimezone().tzname()
    if isinstance(timezone_name, str) and timezone_name.strip():
        return timezone_name.strip()
    return None


def _resolve_guard_device_scopes(*, ci_safe: bool) -> tuple[str, ...]:
    return CI_SAFE_GUARD_DEVICE_SCOPES if ci_safe else DEFAULT_GUARD_DEVICE_SCOPES


def _require_string(payload: dict[str, object], key: str) -> str:
    value = str(payload.get(key) or "").strip()
    if not value:
        raise RuntimeError(f"Guard OAuth token exchange failed: missing {key}.")
    return value


def _parse_guard_token_exchange_payload(
    payload: dict[str, object],
    *,
    require_entitlement: bool = True,
) -> GuardOAuthTokenExchangeResult:
    """Parse a token response; a refresh passes ``require_entitlement=False``.

    A connect replaces the stored credentials, so it needs the plan the
    response grants. A refresh must still save a rotated refresh token when
    the runtime cannot read the plan, and keeps the entitlement it stored.
    """
    access_token = _require_string(payload, "access_token")
    token_type = _require_string(payload, "token_type")
    if token_type.lower() != "bearer":
        raise RuntimeError("Guard OAuth token exchange failed: missing access token.")
    now = datetime.now(timezone.utc)
    expires_in = _int_payload_value(payload, "expires_in", 0)
    try:
        identity = oauth_token_identity(access_token)
    except (NativeRunnerAuthorityError, OSError) as error:
        if require_entitlement:
            # A new connection saved before its claims were read would leave a
            # row no later sync can tell apart from an unbound one.
            raise RuntimeError(
                "Guard OAuth token exchange failed: Guard's local runtime could not read the access token."
            ) from error
        # A refresh keeps the binding already saved with the credential; the
        # rotated refresh token must still reach the store.
        identity: dict[str, str | None] = dict.fromkeys(("grant_id", "machine_id", "workspace_id", "device_id"))
    try:
        access_token_expires_at = oauth_access_token_expires_at(access_token, expires_in=expires_in, now=now)
    except (NativeRunnerAuthorityError, OSError):
        # No saved expiry only means the token is refreshed before reuse.
        access_token_expires_at = None
    return GuardOAuthTokenExchangeResult(
        access_token=access_token,
        access_token_expires_at=access_token_expires_at,
        refresh_token=str(payload.get("refresh_token") or "").strip() or None,
        expires_in=expires_in,
        scope=str(payload.get("scope") or "").strip(),
        token_type=token_type,
        grant_id=identity["grant_id"],
        machine_id=identity["machine_id"],
        device_id=identity["device_id"],
        supply_chain_entitlement=build_oauth_package_firewall_entitlement(
            payload,
            now=now,
            required=require_entitlement,
        ),
        workspace_id=identity["workspace_id"],
        cloud_user_profile=_extract_cloud_user_profile(payload),
        cloud_actions=parse_cloud_actions_connect_report(payload),
    )


def build_device_authorization_copy_payload(response: dict[str, object]) -> dict[str, object]:
    user_code = str(response.get("user_code") or "").strip()
    verification_uri = str(response.get("verification_uri") or "").strip()
    verification_uri_complete = str(response.get("verification_uri_complete") or "").strip()
    if not user_code or not verification_uri:
        raise ValueError("Device authorization response is missing approval instructions.")
    return {
        "status": "waiting_for_approval",
        "user_code": user_code,
        "verification_uri": verification_uri,
        "verification_uri_complete": verification_uri_complete or None,
        "expires_in": _int_payload_value(response, "expires_in", 0),
        "interval": _int_payload_value(response, "interval", 5),
        "next_action": {
            "command": "open",
            "target": verification_uri,
            "message": f"Open {verification_uri} and enter code {user_code}.",
        },
    }


def _device_token_request_body(*, client_id: str, device_code: str) -> bytes:
    return urllib.parse.urlencode(
        {
            "grant_type": DEVICE_CODE_GRANT_TYPE,
            "client_id": client_id,
            "device_code": device_code,
        }
    ).encode("utf-8")


def _refresh_token_request_body(*, client_id: str, refresh_token: str) -> bytes:
    return urllib.parse.urlencode(
        {
            "grant_type": "refresh_token",
            "client_id": client_id,
            "refresh_token": refresh_token,
        }
    ).encode("utf-8")


def _self_revoke_request_body(
    *,
    workspace_id: str,
    revoke_cloud_grant: bool,
) -> bytes:
    return urllib.parse.urlencode(
        {
            "workspace_id": workspace_id,
            "reason": "user_disconnect",
            "revoke_machine_grant": "true" if revoke_cloud_grant else "false",
            "revoke_runtime_grant": "true" if revoke_cloud_grant else "false",
        }
    ).encode("utf-8")


def _load_error_payload(error: urllib.error.HTTPError) -> dict[str, object] | None:
    try:
        raw_body = error.read().decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not raw_body.strip():
        return None
    try:
        payload = json.loads(raw_body)
    except json.JSONDecodeError:
        return None
    return payload if isinstance(payload, dict) else None


def request_device_authorization(url: str, body: str) -> dict[str, object]:
    encoded_body = body.encode("utf-8")
    request = urllib.request.Request(
        url,
        data=encoded_body,
        method="POST",
        headers=_guard_oauth_request_headers(),
    )
    with managed_urlopen(request, timeout=20) as response:
        payload = json.loads(response.read().decode("utf-8"))
    if not isinstance(payload, dict):
        raise RuntimeError("Guard Device Code authorization failed: invalid response.")
    return payload


def _guard_token_request_with_dpop(
    endpoint: str,
    *,
    body: bytes,
    dpop_key_material: GuardDpopKeyMaterial,
    now: datetime | None,
    nonce: str | None,
) -> urllib.request.Request:
    return urllib.request.Request(
        endpoint,
        data=body,
        method="POST",
        headers=_guard_oauth_request_headers(
            dpop=_sign_dpop_proof(
                token_endpoint=endpoint,
                dpop_key_material=dpop_key_material,
                now=now or datetime.now(timezone.utc),
                nonce=nonce,
            ),
        ),
    )


def _rethrow_guard_oauth_http_error(error: urllib.error.HTTPError, _payload: dict[str, object] | None) -> NoReturn:
    raise error


def _raise_guard_oauth_token_exchange_error(
    error: urllib.error.HTTPError, payload: dict[str, object] | None
) -> NoReturn:
    raise _guard_oauth_token_exchange_error_from_http_error(error, payload) from error


def _post_guard_token_request_with_nonce_retry(
    *,
    endpoint: str,
    body: bytes,
    dpop_key_material: GuardDpopKeyMaterial,
    urlopen,
    now: datetime | None,
    on_http_error: Callable[[urllib.error.HTTPError, dict[str, object] | None], NoReturn],
) -> object:
    dpop_nonce: str | None = None
    nonce_retry_count = 0
    while True:
        request = _guard_token_request_with_dpop(
            endpoint,
            body=body,
            dpop_key_material=dpop_key_material,
            now=now,
            nonce=dpop_nonce,
        )
        try:
            with urlopen(request, timeout=20) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            payload = _load_error_payload(error)
            challenge_nonce = _oauth_dpop_nonce_from_http_error(error, payload)
            if challenge_nonce is not None and challenge_nonce != dpop_nonce and nonce_retry_count < 3:
                dpop_nonce = challenge_nonce
                nonce_retry_count += 1
                continue
            on_http_error(error, payload)


def _require_guard_oauth_payload(payload: object) -> dict[str, object]:
    if not isinstance(payload, dict):
        raise RuntimeError("Guard OAuth token exchange failed: invalid response.")
    return payload


def _is_transient_device_poll_error(error: OSError) -> bool:
    """Return True when a poll got no answer; RFC 8628 says to back off and keep polling."""
    if isinstance(error, urllib.error.URLError):
        return isinstance(error.reason, (TimeoutError, ConnectionError))
    return isinstance(error, (TimeoutError, ConnectionError))


def _unanswered_device_poll_error() -> RuntimeError:
    return RuntimeError(
        "Guard Cloud did not answer while HOL Guard waited for approval. "
        "Retry `hol-guard connect --headless` to request a new code."
    )


class GuardDeviceApprovalLostError(RuntimeError):
    """Guard Cloud redeemed the device code on a poll whose answer never arrived."""


def _device_approval_lost_error() -> GuardDeviceApprovalLostError:
    return GuardDeviceApprovalLostError(
        "Guard Cloud approved this device, but its answer was lost on the way back. "
        "Device codes work only once, so HOL Guard needs a new code to finish connecting."
    )


def exchange_guard_device_code(
    *,
    token_endpoint: str,
    client_id: str,
    device_code: str,
    dpop_key_material: GuardDpopKeyMaterial,
    interval_seconds: int,
    expires_in_seconds: int,
    wait_timeout_seconds: float | None = None,
    urlopen=managed_urlopen,
    sleep=time.sleep,
    now: datetime | None = None,
) -> GuardOAuthTokenExchangeResult:
    wait_window_seconds = max(expires_in_seconds, 1)
    if wait_timeout_seconds is not None:
        wait_window_seconds = min(wait_window_seconds, max(wait_timeout_seconds, 0))
    deadline = time.monotonic() + wait_window_seconds
    current_interval = max(interval_seconds, 1)
    dpop_nonce: str | None = None
    nonce_retry_count = 0
    poll_went_unanswered = False
    while True:
        request = _guard_token_request_with_dpop(
            token_endpoint,
            body=_device_token_request_body(client_id=client_id, device_code=device_code),
            dpop_key_material=dpop_key_material,
            now=now,
            nonce=dpop_nonce,
        )
        try:
            with urlopen(request, timeout=20) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            payload = _load_error_payload(error)
            challenge_nonce = _oauth_dpop_nonce_from_http_error(error, payload)
            if challenge_nonce is not None and challenge_nonce != dpop_nonce and nonce_retry_count < 3:
                dpop_nonce = challenge_nonce
                nonce_retry_count += 1
                continue
            oauth_error = str(payload.get("error") or "").strip() if isinstance(payload, dict) else ""
            if oauth_error == "authorization_pending":
                # An answered pending poll proves the code was not redeemed yet.
                poll_went_unanswered = False
                if time.monotonic() >= deadline:
                    raise RuntimeError(
                        "Guard OAuth approval timed out. Retry `hol-guard connect --headless` to request a new code."
                    ) from error
                sleep(float(current_interval))
                continue
            if oauth_error == "slow_down":
                poll_went_unanswered = False
                current_interval = max(current_interval + DEVICE_CODE_SLOW_DOWN_SECONDS, 1)
                if time.monotonic() >= deadline:
                    raise RuntimeError(
                        "Guard OAuth approval timed out. Retry `hol-guard connect --headless` to request a new code."
                    ) from error
                sleep(float(current_interval))
                continue
            if oauth_error == "expired_token":
                raise RuntimeError(
                    "Guard OAuth device approval expired. Retry `hol-guard connect --headless` to request a new code."
                ) from error
            if oauth_error in {"access_denied", "authorization_declined"}:
                raise RuntimeError(
                    "Guard OAuth approval was denied. Retry `hol-guard connect --headless` to request a new code."
                ) from error
            if oauth_error == "invalid_grant" and poll_went_unanswered:
                # A poll that never answered can still have redeemed the code,
                # and Guard Cloud refuses a code twice, so this code is spent.
                raise _device_approval_lost_error() from error
            message = (
                str(payload.get("error_description") or oauth_error or error.reason)
                if isinstance(payload, dict)
                else str(error.reason)
            )
            raise RuntimeError(f"Guard OAuth token exchange failed: {message}") from error
        except (TimeoutError, ConnectionError, urllib.error.URLError) as error:
            if not _is_transient_device_poll_error(error):
                raise
            poll_went_unanswered = True
            # The device code stays valid while one poll goes unanswered, so a
            # slow or briefly unreachable Guard Cloud must not end the wait.
            remaining_seconds = deadline - time.monotonic()
            if remaining_seconds <= 0:
                raise _unanswered_device_poll_error() from error
            # Back off, but never below the interval Guard Cloud asked for.
            current_interval = max(
                current_interval,
                min(current_interval * 2, DEVICE_CODE_TRANSIENT_MAX_INTERVAL_SECONDS),
            )
            sleep(float(min(current_interval, remaining_seconds)))
            # Never start a poll after the wait window closes, even when the
            # backoff sleep ran up to the deadline.
            if time.monotonic() >= deadline:
                raise _unanswered_device_poll_error() from error
            continue
        if not isinstance(payload, dict):
            raise RuntimeError("Guard OAuth token exchange failed: invalid response.")
        return _parse_guard_token_exchange_payload(payload)


def exchange_guard_authorization_code(
    *,
    token_endpoint: str,
    client_id: str,
    code: str,
    redirect_uri: str,
    code_verifier: str,
    dpop_key_material: GuardDpopKeyMaterial,
    urlopen=managed_urlopen,
    now: datetime | None = None,
) -> GuardOAuthTokenExchangeResult:
    request_body = urllib.parse.urlencode(
        {
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": code_verifier,
        }
    ).encode("utf-8")
    payload = _post_guard_token_request_with_nonce_retry(
        endpoint=token_endpoint,
        body=request_body,
        dpop_key_material=dpop_key_material,
        urlopen=urlopen,
        now=now,
        on_http_error=_rethrow_guard_oauth_http_error,
    )
    return _parse_guard_token_exchange_payload(_require_guard_oauth_payload(payload))


def refresh_guard_access_token(
    *,
    token_endpoint: str,
    client_id: str,
    refresh_token: str,
    dpop_key_material: GuardDpopKeyMaterial,
    urlopen=managed_urlopen,
    now: datetime | None = None,
) -> GuardOAuthTokenExchangeResult:
    payload = _post_guard_token_request_with_nonce_retry(
        endpoint=token_endpoint,
        body=_refresh_token_request_body(client_id=client_id, refresh_token=refresh_token),
        dpop_key_material=dpop_key_material,
        urlopen=urlopen,
        now=now,
        on_http_error=_raise_guard_oauth_token_exchange_error,
    )
    return _parse_guard_token_exchange_payload(_require_guard_oauth_payload(payload), require_entitlement=False)


class GuardOAuthTokenExchangeError(RuntimeError):
    def __init__(
        self,
        *,
        oauth_error: str | None,
        oauth_error_description: str | None,
        status_code: int | None,
        reason: str | None,
    ) -> None:
        self.oauth_error = oauth_error
        self.oauth_error_description = oauth_error_description
        self.status_code = status_code
        self.reason = reason
        message = oauth_error_description or oauth_error or reason or "token exchange failed."
        super().__init__(f"Guard OAuth token exchange failed: {message}")


def _guard_oauth_token_exchange_error_from_http_error(
    error: urllib.error.HTTPError,
    payload: object,
) -> GuardOAuthTokenExchangeError:
    oauth_error = payload.get("error") if isinstance(payload, dict) else None
    oauth_error_description = payload.get("error_description") if isinstance(payload, dict) else None
    return GuardOAuthTokenExchangeError(
        oauth_error=str(oauth_error).strip() if isinstance(oauth_error, str) and oauth_error.strip() else None,
        oauth_error_description=(
            str(oauth_error_description).strip()
            if isinstance(oauth_error_description, str) and oauth_error_description.strip()
            else None
        ),
        status_code=error.code,
        reason=str(error.reason).strip() if str(error.reason).strip() else None,
    )


def _oauth_refresh_error_means_grant_inactive(error: Exception) -> bool:
    if isinstance(error, GuardOAuthTokenExchangeError):
        oauth_error = (error.oauth_error or "").strip().lower()
        if error.status_code not in {400, 401, 403}:
            return False
        return oauth_error == "invalid_grant"
    message = str(error).strip().lower()
    return "missing, expired, or already consumed" in message


def revoke_guard_self_oauth_grant(
    *,
    oauth_client: GuardOAuthClientConfig,
    access_token: str,
    workspace_id: str,
    revoke_cloud_grant: bool,
    dpop_key_material: GuardDpopKeyMaterial,
    urlopen=managed_urlopen,
    now: datetime | None = None,
) -> None:
    revoke_url = f"{oauth_client.issuer.rstrip('/')}{_SELF_REVOKE_PATH}"
    dpop_nonce: str | None = None
    nonce_retry_count = 0
    while True:
        request = urllib.request.Request(
            revoke_url,
            data=_self_revoke_request_body(
                workspace_id=workspace_id,
                revoke_cloud_grant=revoke_cloud_grant,
            ),
            method="POST",
            headers={
                **_guard_oauth_request_headers(
                    dpop=_sign_dpop_proof(
                        token_endpoint=revoke_url,
                        dpop_key_material=dpop_key_material,
                        now=now or datetime.now(timezone.utc),
                        nonce=dpop_nonce,
                        access_token=access_token,
                    ),
                ),
                "Authorization": f"Bearer {access_token}",
            },
        )
        try:
            with urlopen(request, timeout=20):
                return
        except urllib.error.HTTPError as error:
            payload = _load_error_payload(error)
            challenge_nonce = _oauth_dpop_nonce_from_http_error(error, payload)
            if challenge_nonce is not None and challenge_nonce != dpop_nonce and nonce_retry_count < 3:
                dpop_nonce = challenge_nonce
                nonce_retry_count += 1
                continue
            message = (
                str(payload.get("error_description") or payload.get("error") or error.reason)
                if isinstance(payload, dict)
                else str(error.reason)
            )
            raise RuntimeError(f"Guard OAuth disconnect failed: {message}") from error


def _require_oauth_credential_string(credentials: dict[str, object], key: str) -> str:
    value = credentials.get(key)
    if isinstance(value, str) and value.strip():
        return value.strip()
    raise RuntimeError("Guard Cloud is not connected yet. Run `hol-guard connect`.")


def _oauth_dpop_key_material_from_credentials(
    credentials: dict[str, object],
) -> GuardDpopKeyMaterial:
    dpop_private_key_pem = _require_oauth_credential_string(credentials, "dpop_private_key_pem")
    dpop_public_jwk = credentials.get("dpop_public_jwk")
    if not isinstance(dpop_public_jwk, dict):
        raise RuntimeError("Guard Cloud is not connected yet. Run `hol-guard connect`.")
    return GuardDpopKeyMaterial(
        algorithm="ES256",
        private_key_pem=dpop_private_key_pem,
        public_jwk={str(key): str(value) for key, value in dpop_public_jwk.items()},
        public_jwk_thumbprint=_require_oauth_credential_string(
            credentials,
            "dpop_public_jwk_thumbprint",
        ),
    )


def _persist_oauth_local_credentials(**kwargs: Unpack[OAuthCredentialUpdateParams]) -> None:
    persist_oauth_local_credentials(
        reconcile=lambda target: reconcile_connect_state_with_oauth_entitlement(target, now=kwargs["now"]),
        **kwargs,
    )


def run_guard_disconnect_command(
    *,
    store: GuardStore,
    revoke_cloud_grant: bool,
    now: str | None = None,
    urlopen=managed_urlopen,
) -> dict[str, object]:
    store.repair_oauth_local_credential_storage_from_primary()
    credentials = store.get_oauth_local_credentials(allow_primary=True)
    if credentials is None:
        return {
            "status": "not_connected",
            "cloud_grant_revoked": False,
            "reconnect_command": CONNECT_COMMAND,
        }

    issuer = _require_oauth_credential_string(credentials, "issuer")
    client_id = _require_oauth_credential_string(credentials, "client_id")
    refresh_token = _require_oauth_credential_string(credentials, "refresh_token")
    workspace_id = _require_oauth_credential_string(credentials, "workspace_id")
    dpop_key_material = _oauth_dpop_key_material_from_credentials(credentials)
    oauth_client = resolve_guard_oauth_client_config(issuer)
    exchange_now = datetime.fromisoformat(now) if isinstance(now, str) else datetime.now(timezone.utc)
    timestamp = now or exchange_now.isoformat()
    try:
        token_result = refresh_guard_access_token(
            token_endpoint=oauth_client.token_endpoint,
            client_id=client_id,
            refresh_token=refresh_token,
            dpop_key_material=dpop_key_material,
            urlopen=urlopen,
            now=exchange_now,
        )
    except RuntimeError as error:
        if not _oauth_refresh_error_means_grant_inactive(error):
            raise
        store.clear_oauth_local_credentials()
        return {
            "status": "disconnected",
            "cloud_grant_revoked": False,
            "cloud_grant_status": "already_inactive",
            "detail": "Guard Cloud grant was already expired. Cleared local sign-in on this machine.",
            "reconnect_command": CONNECT_COMMAND,
        }
    rotated_refresh_token = token_result.refresh_token
    persisted_device_id = _read_nested_string(credentials, "device_id")
    if (rotated_refresh_token and rotated_refresh_token != refresh_token) or (
        token_result.device_id and token_result.device_id != persisted_device_id
    ):
        _persist_oauth_local_credentials(
            store=store,
            issuer=oauth_client.issuer,
            client_id=client_id,
            refresh_token=rotated_refresh_token or refresh_token,
            dpop_key_material=dpop_key_material,
            grant_id=_read_nested_string(credentials, "grant_id"),
            machine_id=_read_nested_string(credentials, "machine_id"),
            device_id=token_result.device_id or persisted_device_id,
            supply_chain_entitlement=token_result.supply_chain_entitlement,
            workspace_id=workspace_id,
            cloud_user_profile=token_result.cloud_user_profile,
            runtime_id=_read_nested_string(credentials, "runtime_id"),
            runtime_label=_read_nested_string(credentials, "runtime_label"),
            access_token=token_result.access_token,
            access_token_expires_at=token_result.access_token_expires_at,
            now=timestamp,
        )
    revoke_guard_self_oauth_grant(
        oauth_client=oauth_client,
        access_token=token_result.access_token,
        workspace_id=workspace_id,
        revoke_cloud_grant=revoke_cloud_grant,
        dpop_key_material=dpop_key_material,
        urlopen=urlopen,
        now=exchange_now,
    )
    store.clear_oauth_local_credentials()
    return {
        "status": "disconnected",
        "cloud_grant_revoked": revoke_cloud_grant,
        "reconnect_command": CONNECT_COMMAND,
    }


def run_guard_connect_repair_command(
    *,
    store: GuardStore,
    sync_url: str,
    connect_url: str,
) -> dict[str, object]:
    repair_result = prepare_guard_cloud_connect_authorization(store)
    payload = build_connect_status_payload(
        store=store,
        sync_url=sync_url,
        connect_url=connect_url,
        action="repair",
    )
    payload.update(repair_result)
    if repair_result.get("cleared_stale_sign_in"):
        payload["repair_message"] = (
            "Cleared expired Guard Cloud sign-in on this device. Run hol-guard connect to sign in again."
        )
        payload["recovery_command"] = CONNECT_COMMAND
    elif not repair_result.get("existing_sign_in_valid"):
        payload["repair_message"] = "Run hol-guard connect to sign in to Guard Cloud on this device."
        payload["recovery_command"] = CONNECT_COMMAND
    return payload


def run_guard_device_connect_command(
    *,
    store: GuardStore,
    connect_url: str,
    request_device_authorization=request_device_authorization,
    token_urlopen=managed_urlopen,
    sleep=time.sleep,
    now: str | None = None,
    wait_timeout_seconds: float | None = None,
    announce_copy=None,
    open_browser=None,
    ci_safe: bool = False,
    machine_label: str | None = None,
    include_sync_auth_context: bool = False,
    cloud_actions_declined: bool = False,
    recipient_profile: str | None = None,
) -> dict[str, object]:
    runtime_id, runtime_label = HEADLESS_RUNTIME_ID, HEADLESS_RUNTIME_LABEL
    scopes = _resolve_guard_device_scopes(ci_safe=ci_safe)
    if recipient_profile is not None:
        from uuid import UUID

        try:
            canonical = str(UUID(recipient_profile))
        except ValueError:
            canonical = None
        if connect_url != DEFAULT_GUARD_CONNECT_URL or canonical != recipient_profile:
            raise ValueError("Use the original Cluster invitation.")
        if not cluster_access_enabled(store.guard_home):
            raise ValueError("Turn on Clusters in Experimental settings in Guard alpha first.")
        if store.guard_source != "default" or store.get_oauth_local_credential_health()["configured"]:
            raise ValueError("Use a separate Guard profile to keep the existing sign-in.")
        runtime_id, runtime_label = f"cluster-{recipient_profile}", "Private Cluster inbox"
        scopes = ("guard:cluster.inbox", "guard:offline_access")
        cloud_actions_declined = True
    prepared = prepare_guard_cloud_connect_authorization(store)
    if recipient_profile is not None and (
        prepared["existing_sign_in_valid"] or store.get_oauth_local_credential_health()["configured"]
    ):
        raise ValueError("Use a separate Guard profile to keep the existing sign-in.")
    device = store.get_device_metadata()
    _, allowed_origin = resolve_connect_url(connect_url)
    oauth_client = resolve_guard_oauth_client_config(allowed_origin)
    dpop_key_material = generate_dpop_key_pair()
    resolved_machine_label = machine_label.strip() if isinstance(machine_label, str) else ""
    request_body = build_device_authorization_request_body(
        machine_id=str(device["installation_id"]),
        machine_label=resolved_machine_label or str(device["device_label"]),
        machine_location_label=resolve_machine_location_label(),
        runtime_id=runtime_id,
        runtime_label=runtime_label,
        client_id=oauth_client.client_id,
        scopes=scopes,
        cloud_actions_declined=cloud_actions_declined,
    )
    restarts_left = DEVICE_CODE_LOST_APPROVAL_RESTARTS
    approval_lost = False
    # A restart with a new code shares the caller's wait budget instead of
    # starting a fresh one.
    command_deadline = time.monotonic() + wait_timeout_seconds if wait_timeout_seconds is not None else None
    while True:
        response = request_device_authorization(
            oauth_client.device_authorization_endpoint,
            request_body,
        )
        payload = build_device_authorization_copy_payload(response)
        payload["connect_mode"] = "device_code"
        if approval_lost:
            payload["approval_lost"] = True
        if open_browser is not None:
            next_action = payload.get("next_action")
            target = next_action.get("target") if isinstance(next_action, dict) else None
            opened = False
            if isinstance(target, str) and target:
                opened = bool(open_browser(target))
            payload["browser_opened"] = opened
        if announce_copy is not None:
            announce_copy(payload)
        device_code = str(response.get("device_code") or "").strip()
        if not device_code:
            raise ValueError("Device authorization response is missing device_code.")
        try:
            token_result = exchange_guard_device_code(
                token_endpoint=oauth_client.token_endpoint,
                client_id=oauth_client.client_id,
                device_code=device_code,
                dpop_key_material=dpop_key_material,
                interval_seconds=_int_payload_value(response, "interval", 5),
                expires_in_seconds=_int_payload_value(response, "expires_in", 0),
                wait_timeout_seconds=(
                    max(command_deadline - time.monotonic(), 0) if command_deadline is not None else None
                ),
                urlopen=token_urlopen,
                sleep=sleep,
                now=datetime.fromisoformat(now) if now else None,
            )
        except GuardDeviceApprovalLostError as error:
            out_of_time = command_deadline is not None and time.monotonic() >= command_deadline
            if restarts_left <= 0 or out_of_time:
                raise RuntimeError(f"{error} Retry `hol-guard connect --headless` to request a new code.") from error
            # The spent code cannot be redeemed again; ask for a new one and
            # show it, so the user approves once more instead of starting over.
            restarts_left -= 1
            approval_lost = True
            continue
        break
    if recipient_profile is not None and (
        set(token_result.scope.split()) != set(scopes)
        or not cluster_access_enabled(store.guard_home)
        or store.get_oauth_local_credential_health()["configured"]
    ):
        raise RuntimeError("Cluster inbox approval changed. Reconnect from Guard.")
    if token_result.refresh_token is None:
        raise RuntimeError("Guard OAuth token exchange failed: missing refresh token.")
    timestamp = now or datetime.now(timezone.utc).isoformat()
    _persist_oauth_local_credentials(
        store=store,
        issuer=oauth_client.issuer,
        client_id=oauth_client.client_id,
        refresh_token=token_result.refresh_token,
        dpop_key_material=dpop_key_material,
        grant_id=token_result.grant_id,
        **token_result.target_binding(),
        supply_chain_entitlement=token_result.supply_chain_entitlement,
        workspace_id=token_result.workspace_id,
        cloud_user_profile=token_result.cloud_user_profile,
        runtime_id=runtime_id,
        runtime_label=runtime_label,
        require_empty=recipient_profile is not None,
        access_token=token_result.access_token,
        access_token_expires_at=token_result.access_token_expires_at,
        now=timestamp,
    )
    sync_url = _oauth_sync_url_from_issuer(oauth_client.issuer)
    payload.update(
        {
            "status": "connected",
            "grant_id": token_result.grant_id,
            "machine_id": token_result.machine_id,
            "workspace_id": token_result.workspace_id,
            "connect_url": connect_url,
            "sync_url": sync_url,
            "connect_command": CONNECT_COMMAND,
            "connect_status_command": CONNECT_STATUS_COMMAND,
            "connect_repair_command": CONNECT_REPAIR_COMMAND,
            "cloud_actions": record_connect_cloud_actions(
                store, grant_id=token_result.grant_id, report=token_result.cloud_actions, now=timestamp
            ),
        }
    )
    if include_sync_auth_context:
        payload[CONNECT_SYNC_AUTH_CONTEXT_KEY] = _build_sync_auth_context(
            access_token=token_result.access_token,
            dpop_key_material=dpop_key_material,
            sync_url=sync_url,
        )
    return payload


def run_guard_browser_connect_command(
    *,
    store: GuardStore,
    connect_url: str,
    start_browser_session=start_guard_browser_session,
    open_browser=None,
    exchange_authorization_code=exchange_guard_authorization_code,
    now: str | None = None,
    wait_timeout_seconds: float = 180,
    include_sync_auth_context: bool = False,
    cloud_workspace_id: str | None = None,
    cloud_actions_declined: bool = False,
) -> dict[str, object]:
    from .progress import GuardProgress

    with GuardProgress(total=6, title="Guard Connect") as bar:
        bar.step("Preparing authorization...")
        prepare_guard_cloud_connect_authorization(store)
        device = store.get_device_metadata()
        _, allowed_origin = resolve_connect_url(connect_url)
        oauth_client = resolve_guard_oauth_client_config(allowed_origin)
        browser_opener = open_browser if open_browser is not None else open_browser_url

        bar.step("Starting browser session...")
        session = start_browser_session(
            connect_url=connect_url,
            machine_id=str(device["installation_id"]),
            machine_label=str(device["device_label"]),
            cloud_workspace_id=cloud_workspace_id,
            cloud_actions_declined=cloud_actions_declined,
        )
        try:
            bar.step("Opening browser for sign-in...")
            browser_opened = bool(browser_opener(session.authorize_url))
            bar.step("Waiting for authentication (complete sign-in in your browser)...")
            callback = session.wait_for_callback(wait_timeout_seconds)
            bar.step("Exchanging authorization code for tokens...")
            token_result = exchange_authorization_code(
                token_endpoint=oauth_client.token_endpoint,
                client_id=oauth_client.client_id,
                code=callback.code,
                redirect_uri=session.redirect_uri,
                code_verifier=session.pkce_verifier,
                dpop_key_material=session.dpop_key_material,
            )
        finally:
            session.close()
        if token_result.refresh_token is None:
            raise RuntimeError("Guard OAuth token exchange failed: missing refresh token.")
        bar.step("Saving credentials locally...")
        timestamp = now or datetime.now(timezone.utc).isoformat()
        _persist_oauth_local_credentials(
            store=store,
            issuer=oauth_client.issuer,
            client_id=oauth_client.client_id,
            refresh_token=token_result.refresh_token,
            dpop_key_material=session.dpop_key_material,
            grant_id=token_result.grant_id,
            **token_result.target_binding(),
            supply_chain_entitlement=token_result.supply_chain_entitlement,
            workspace_id=token_result.workspace_id,
            cloud_user_profile=token_result.cloud_user_profile,
            runtime_id=HEADLESS_RUNTIME_ID,
            runtime_label=HEADLESS_RUNTIME_LABEL,
            access_token=token_result.access_token,
            access_token_expires_at=token_result.access_token_expires_at,
            now=timestamp,
        )
        bar.done("Authorization complete")

    sync_url = _oauth_sync_url_from_issuer(oauth_client.issuer)
    payload: dict[str, object] = {
        "status": "connected",
        "connect_mode": "browser_oauth",
        "browser_opened": browser_opened,
        "authorize_url": session.authorize_url,
        "redirect_uri": session.redirect_uri,
        "grant_id": token_result.grant_id,
        "machine_id": token_result.machine_id,
        "workspace_id": token_result.workspace_id,
        "connect_url": connect_url,
        "sync_url": sync_url,
        "connect_command": CONNECT_COMMAND,
        "connect_status_command": CONNECT_STATUS_COMMAND,
        "connect_repair_command": CONNECT_REPAIR_COMMAND,
        "cloud_actions": record_connect_cloud_actions(
            store, grant_id=token_result.grant_id, report=token_result.cloud_actions, now=timestamp
        ),
    }
    if include_sync_auth_context:
        payload[CONNECT_SYNC_AUTH_CONTEXT_KEY] = _build_sync_auth_context(
            access_token=token_result.access_token,
            dpop_key_material=session.dpop_key_material,
            sync_url=sync_url,
        )
    return payload


_SYNC_SUMMARY_UNAVAILABLE_REASON = (
    "The native Guard runtime is unavailable, so the last Guard Cloud sync cannot be read."
)


def _connected_milestone(has_sync_summary: bool, unavailable_reason: str | None) -> str:
    """The first-sync milestone of a connected machine with no stored connect state."""

    if unavailable_reason is not None:
        return "sync_status_unavailable"
    if has_sync_summary:
        return "first_sync_succeeded"
    return "first_sync_pending"


def build_connect_status_payload(
    *,
    store: GuardStore,
    sync_url: str,
    connect_url: str,
    action: str = "status",
) -> dict[str, object]:
    review_event_binding: dict[str, str] | None
    review_event_status: dict[str, object]
    try:
        review_event_binding = store.get_review_event_oauth_binding()
        review_event_status = store.review_event_outbox_status(
            now=datetime.now(timezone.utc).isoformat(),
            **(
                {key: value for key, value in review_event_binding.items() if key != "oauth_source"}
                if review_event_binding is not None
                else {}
            ),
        )
    except NativeGuardStoreUnavailable as error:
        review_event_binding = None
        review_event_status = unavailable_outbox_status(error)
    latest_state = store.get_effective_guard_connect_state(now=datetime.now(timezone.utc).isoformat())
    cloud_profile = store.get_cloud_sync_profile()
    oauth_storage_health = store.get_oauth_local_credential_health()
    oauth_required = connect_state_requires_oauth(latest_state=latest_state, cloud_profile=cloud_profile)
    latest_state = normalize_connect_state_for_missing_oauth(
        latest_state=latest_state,
        oauth_storage_health=oauth_storage_health,
        oauth_required=oauth_required,
    )
    oauth_repair_required = (
        bool(oauth_storage_health.get("configured")) and oauth_storage_health.get("state") == "degraded"
    )
    sync_summary_unavailable: str | None = None
    try:
        has_sync_summary = bool(store.cloud_status_rows().sync_summary)
    except NativeGuardStoreUnavailable as error:
        # The receipt sync summary is unknown: report that, never a guessed milestone.
        has_sync_summary = False
        sync_summary_unavailable = error.reason
    status = str(latest_state.get("status") or "not_paired") if latest_state is not None else "not_paired"
    milestone = str(latest_state.get("milestone") or "not_started") if latest_state is not None else "not_started"
    reason = latest_state.get("reason") if latest_state is not None else None
    stored_sync_url = latest_state.get("sync_url") if latest_state is not None else None
    if latest_state is None and cloud_profile is not None:
        status = "connected"
        milestone = _connected_milestone(has_sync_summary, sync_summary_unavailable)
        if sync_summary_unavailable is not None:
            reason = _SYNC_SUMMARY_UNAVAILABLE_REASON
    recovery_command = connect_recovery_command(latest_state)
    if latest_state is None and cloud_profile is not None and has_sync_summary:
        recovery_command = "hol-guard sync"
    if oauth_repair_required and cloud_profile is None:
        status = "retry_required"
        milestone = "first_sync_failed"
        reason = "Guard Cloud authorization on this machine is incomplete. Run hol-guard connect again."
        recovery_command = CONNECT_COMMAND
    elif oauth_required and not bool(oauth_storage_health.get("configured")) and status == "connected":
        status = "retry_required"
        milestone = "first_sync_failed"
        if not isinstance(reason, str) or not reason.strip():
            reason = "Guard Cloud authorization on this machine is incomplete. Run hol-guard connect again."
        recovery_command = CONNECT_COMMAND
    payload: dict[str, object] = {
        "status": status,
        "milestone": milestone,
        "reason": reason,
        "latest_connect_state": latest_state,
        "sync_url": (
            stored_sync_url
            if isinstance(stored_sync_url, str) and stored_sync_url.strip()
            else (cloud_profile["sync_url"] if cloud_profile is not None else sync_url)
        ),
        "connect_url": connect_url,
        "connect_command": CONNECT_COMMAND,
        "recovery_command": recovery_command,
        "connect_status_command": CONNECT_STATUS_COMMAND,
        "connect_repair_command": CONNECT_REPAIR_COMMAND,
        "review_event_outbox": review_event_status,
        "sync_summary": (
            {"available": True}
            if sync_summary_unavailable is None
            else {"available": False, "unavailable_reason": sync_summary_unavailable}
        ),
        "cloud_actions": connect_status_cloud_actions(store, oauth_storage_health=oauth_storage_health),
    }
    if review_event_status.get("binding_state") == "quarantined" and review_event_binding is not None:
        source = review_event_binding["oauth_source"]
        workspace_id = review_event_binding["workspace_id"]
        recovery_arguments = [
            "hol-guard",
            "connect",
            "reassign-quarantined",
            "--confirm-source",
            source,
            "--confirm-workspace",
            workspace_id,
        ]
        payload.update(portable_command_payload("review_event_recovery_command", recovery_arguments))
    if action in {"repair", "re-pair"}:
        payload["repair_action"] = "rerun_connect"
        payload["repair_message"] = "Run hol-guard connect to start browser sign-in."
    elif (oauth_repair_required and cloud_profile is None) or (
        oauth_required and not bool(oauth_storage_health.get("configured")) and payload["status"] == "retry_required"
    ):
        payload["repair_message"] = "Run hol-guard connect again to repair local Guard Cloud authorization."
    return payload


def connect_state_requires_oauth(
    *,
    latest_state: Mapping[str, object] | None,
    cloud_profile: Mapping[str, object] | None,
) -> bool:
    request_id = latest_state.get("request_id") if latest_state is not None else None
    if isinstance(request_id, str) and bool(request_id.strip()):
        return True
    auth_mode = cloud_profile.get("auth_mode") if isinstance(cloud_profile, dict) else None
    return auth_mode == "oauth"


def normalize_connect_state_for_missing_oauth(
    *,
    latest_state: dict[str, object] | None,
    oauth_storage_health: dict[str, object],
    oauth_required: bool,
) -> dict[str, object] | None:
    if latest_state is None:
        return latest_state
    if not oauth_required:
        return latest_state
    oauth_state = str(oauth_storage_health.get("state") or "")
    oauth_configured = bool(oauth_storage_health.get("configured"))
    if oauth_state != "degraded" and oauth_configured:
        return latest_state
    status = str(latest_state.get("status") or "")
    if status != "connected":
        return latest_state
    normalized = dict(latest_state)
    normalized["status"] = "retry_required"
    normalized["milestone"] = "first_sync_failed"
    normalized["reason"] = "Guard Cloud authorization on this machine is incomplete. Run hol-guard connect again."
    poll_after_ms = latest_state.get("poll_after_ms")
    return build_connect_state_response(
        normalized,
        poll_after_ms=poll_after_ms if isinstance(poll_after_ms, int) else None,
    )


def connect_recovery_command(latest_state: dict[str, object] | None) -> str:
    if latest_state is None:
        return CONNECT_COMMAND
    milestone = str(latest_state.get("milestone") or "")
    status = str(latest_state.get("status") or "")
    if status in {"retry_required", "expired"} or milestone in {"first_sync_failed", "expired", "sync_not_available"}:
        return CONNECT_COMMAND
    if status == "connected" and milestone == "first_sync_succeeded":
        return "hol-guard sync"
    return CONNECT_COMMAND


def connect_retry_refresh_race_from_reason(reason: str | None) -> bool:
    return isinstance(reason, str) and "already consumed" in reason.lower()


def connect_retry_required_from_state(latest_state: dict[str, object] | None) -> bool:
    if latest_state is None:
        return False
    status = latest_state.get("status")
    milestone = latest_state.get("milestone")
    status_text = status if isinstance(status, str) and status else None
    milestone_text = milestone if isinstance(milestone, str) and milestone else None
    return status_text == "retry_required" or milestone_text == "first_sync_failed"


def connect_retry_refresh_race_from_state(latest_state: dict[str, object] | None) -> bool:
    if latest_state is None or not connect_retry_required_from_state(latest_state):
        return False
    reason = latest_state.get("reason")
    return connect_retry_refresh_race_from_reason(reason if isinstance(reason, str) and reason else None)


def resolve_guard_cloud_state(
    *,
    sync_configured: bool,
    sync_completed: bool,
    remote_payload_active: bool,
    oauth_repair_required: bool = False,
    connect_retry_required: bool = False,
) -> str:
    if not sync_configured:
        return "local_only"
    if oauth_repair_required:
        return "local_only"
    if connect_retry_required:
        return "local_only" if sync_completed or remote_payload_active else "paired_waiting"
    if sync_completed or remote_payload_active:
        return "paired_active"
    return "paired_waiting"
