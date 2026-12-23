"""Validation for advertised OAuth metadata without contacting advertised endpoints."""

import json
import math
import time
from typing import NoReturn, Protocol, cast
from urllib.parse import ParseResult

from .guard.strict_json_pairs import unique_json_object
from .mcp_oauth_challenge import bearer_parameters
from .mcp_oauth_fields import advertised_bearer_methods, advertised_scope_count, https_metadata_url
from .pinned_https import PinnedHTTPSResponse, rate_limit_details
from .verification_case import VerificationCase, rate_limited_case

MCP_REMOTE_METADATA_MAX_BODY_BYTES = 32 * 1024


class MetadataProbe(Protocol):
    def __call__(
        self,
        parsed: ParseResult,
        addresses: tuple[str, ...],
        *,
        timeout_seconds: float,
        max_body_bytes: int,
    ) -> PinnedHTTPSResponse: ...


def _same_remote_origin(left: ParseResult, right: ParseResult) -> bool:
    try:
        left_port = left.port or 443
        right_port = right.port or 443
    except ValueError:
        return False
    return (left.hostname or "").rstrip(".").lower() == (right.hostname or "").rstrip(
        "."
    ).lower() and left_port == right_port


def _well_known_paths(issuer: ParseResult, *, authorization_server: bool) -> tuple[str, ...]:
    path = (issuer.path + (f";{issuer.params}" if issuer.params else "")).rstrip("/")
    if authorization_server:
        if not path:
            return ("/.well-known/oauth-authorization-server", "/.well-known/openid-configuration")
        return (
            f"/.well-known/oauth-authorization-server{path}",
            f"/.well-known/openid-configuration{path}",
            f"{path}/.well-known/openid-configuration",
        )
    return (
        f"/.well-known/oauth-protected-resource{path}" if path else "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource",
    )


def _same_origin_url(parsed: ParseResult, path: str) -> ParseResult:
    return parsed._replace(path=path, params="", query="", fragment="")


def _metadata_media_types(response: PinnedHTTPSResponse) -> list[str]:
    return [
        value.partition(";")[0].strip().lower() for name, value in response.headers if name.lower() == "content-type"
    ]


def _reject_non_json_constant(_constant: str) -> NoReturn:
    raise ValueError("Metadata contains a non-JSON numeric constant")


def _finite_float(token: str) -> float:
    number = float(token)
    if not math.isfinite(number):
        raise ValueError("Metadata contains a non-finite number")
    return number


def _within_depth(value: object, remaining: int = 64) -> bool:
    if not isinstance(value, (dict, list)):
        return True
    children = cast("dict[str, object]", value).values() if isinstance(value, dict) else cast("list[object]", value)
    return remaining > 0 and all(_within_depth(child, remaining - 1) for child in children)


def _metadata_document(response: PinnedHTTPSResponse) -> dict[str, object] | None:
    if response.body_truncated or not response.body_complete:
        return None
    if _metadata_media_types(response) != ["application/json"]:
        return None
    try:
        payload = json.loads(
            response.body.decode("utf-8"),
            object_pairs_hook=unique_json_object,
            parse_constant=_reject_non_json_constant,
            parse_float=_finite_float,
        )
    except (ValueError, RecursionError):
        return None
    return payload if isinstance(payload, dict) and _within_depth(payload) else None


def _probe_authorization_server_metadata(
    protected_resource: ParseResult,
    addresses: tuple[str, ...],
    authorization_server: ParseResult,
    authorization_server_identifier: str,
    *,
    probe: MetadataProbe,
    deadline: float,
) -> tuple[list[VerificationCase], dict[str, object]]:
    cases: list[VerificationCase] = []
    details: dict[str, object] = {
        "authorizationServerSameOrigin": _same_remote_origin(protected_resource, authorization_server),
        "issuerMatched": False,
        "pkceS256": False,
        "status": "unverified",
    }
    if not _same_remote_origin(protected_resource, authorization_server):
        cases.append(
            VerificationCase(
                "mcp",
                "authorization server metadata",
                True,
                (
                    "Authorization server metadata is on a different origin and was not fetched "
                    "without explicit authorization"
                ),
                "unverified-authorization-metadata",
            )
        )
        return cases, details
    auth_addresses = addresses
    for path in _well_known_paths(authorization_server, authorization_server=True):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        candidate = _same_origin_url(authorization_server, path)
        try:
            response = probe(
                candidate,
                auth_addresses,
                timeout_seconds=remaining,
                max_body_bytes=MCP_REMOTE_METADATA_MAX_BODY_BYTES,
            )
        except TimeoutError:
            break
        except Exception:
            continue
        if response.status == 429:
            rate_limit = rate_limit_details(response)
            return [
                rate_limited_case(
                    "authorization server metadata", "Authorization server rate limited discovery", rate_limit
                )
            ], {**details, "status": "rate-limited", "rateLimit": rate_limit}
        if time.monotonic() >= deadline:
            break
        if response.status != 200:
            continue
        document = _metadata_document(response)
        if document is None:
            if "application/json" in _metadata_media_types(response):
                details["status"] = "invalid"
                break
            continue
        issuer = document.get("issuer")
        details["issuerMatched"] = isinstance(issuer, str) and issuer == authorization_server_identifier
        pkce_methods = document.get("code_challenge_methods_supported")
        details["pkceS256"] = (
            isinstance(pkce_methods, list)
            and all(isinstance(item, str) for item in pkce_methods)
            and "S256" in pkce_methods
        )
        details["authorizationEndpointHttps"] = https_metadata_url(document.get("authorization_endpoint")) is not None
        details["tokenEndpointHttps"] = https_metadata_url(document.get("token_endpoint")) is not None
        response_types = document.get("response_types_supported")
        advertised_grants = document.get("grant_types_supported", ["authorization_code"])
        grant_types = (
            cast("list[str]", advertised_grants)
            if isinstance(advertised_grants, list) and all(isinstance(item, str) for item in advertised_grants)
            else []
        )
        client_credentials = "client_credentials" in grant_types
        details["clientCredentialsAdvertised"] = client_credentials
        details["authorizationCodeAdvertised"] = (
            isinstance(response_types, list)
            and all(isinstance(item, str) for item in response_types)
            and "code" in response_types
            and "authorization_code" in grant_types
        )
        scope_error = None
        try:
            scope_count = advertised_scope_count(document)
        except ValueError as exc:
            scope_error = str(exc)
        else:
            if scope_count is not None:
                details["authorizationScopeCount"] = scope_count
        failure: tuple[str, str] | None = None
        if not details["issuerMatched"]:
            failure = ("Authorization server issuer does not match the discovered issuer", "issuer-mismatch")
        elif scope_error:
            failure = (scope_error, "authorization-metadata")
        elif not details["tokenEndpointHttps"]:
            failure = (
                "Authorization server metadata must advertise a valid HTTPS token endpoint",
                "authorization-metadata",
            )
        elif set(grant_types) == {"client_credentials"}:
            cases.append(
                VerificationCase(
                    "mcp",
                    "authorization server metadata",
                    True,
                    "Client credentials were advertised; credentialed access is unverified",
                    "unverified-authorization-metadata",
                )
            )
            return cases, details
        elif not details["pkceS256"]:
            failure = ("Authorization server metadata does not advertise S256 PKCE", "pkce-required")
        elif not details["authorizationEndpointHttps"]:
            failure = (
                "Authorization server metadata must advertise a valid HTTPS authorization endpoint",
                "authorization-metadata",
            )
        elif not details["authorizationCodeAdvertised"]:
            failure = (
                "Authorization server metadata does not advertise the authorization code flow",
                "authorization-metadata",
            )
        if failure is not None:
            message, classification = failure
            cases.append(VerificationCase("mcp", "authorization server metadata", False, message, classification))
            details["status"] = "invalid"
            return cases, details
        cases.append(
            VerificationCase(
                "mcp",
                "authorization server metadata",
                True,
                "Authorization server issuer, HTTPS endpoints, and authorization code with S256 PKCE advertised",
                "authorization-metadata",
            )
        )
        details["status"] = "verified"
        return cases, details
    cases.append(
        VerificationCase(
            "mcp",
            "authorization server metadata",
            False,
            "Authorization server metadata was unavailable or invalid",
            "authorization-metadata",
        )
    )
    if details.get("status") != "invalid":
        details["status"] = "unavailable"
    return cases, details


def probe_remote_authorization_metadata(
    endpoint: ParseResult,
    addresses: tuple[str, ...],
    *,
    probe: MetadataProbe,
    deadline: float,
    headers: tuple[tuple[str, str], ...],
) -> tuple[list[VerificationCase], dict[str, object]]:
    endpoint = endpoint._replace(fragment="")
    try:
        metadata_url, requested_scopes = bearer_parameters(headers)
    except ValueError:
        return [
            VerificationCase(
                "mcp",
                "remote auth metadata",
                False,
                "Invalid or ambiguous Bearer metadata or scope parameters",
                "authorization-metadata",
            )
        ], {"metadataStatus": "invalid"}
    candidates: list[ParseResult] = []
    if metadata_url:
        candidate = https_metadata_url(metadata_url)
        if candidate is None or not _same_remote_origin(endpoint, candidate):
            return [
                VerificationCase(
                    "mcp",
                    "remote auth metadata",
                    False,
                    "WWW-Authenticate metadata URL is not a same-origin HTTPS URL",
                    "unsafe-authorization-metadata",
                )
            ], {"metadataStatus": "unsafe"}
        candidates.append(candidate)
    elif endpoint.query:
        # Deriving a different path must not forward a query from the configured endpoint.
        return [
            VerificationCase(
                "mcp",
                "remote auth metadata",
                True,
                "A query-specific endpoint did not advertise a metadata URL; OAuth compatibility is unverified",
                "unverified-authorization-metadata",
            )
        ], {"metadataStatus": "not-probed"}
    else:
        candidates.extend(
            _same_origin_url(endpoint, path) for path in _well_known_paths(endpoint, authorization_server=False)
        )
    invalid_document = False
    for candidate in candidates:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return _resource_timeout()
        try:
            response = probe(
                candidate,
                addresses,
                timeout_seconds=remaining,
                max_body_bytes=MCP_REMOTE_METADATA_MAX_BODY_BYTES,
            )
        except TimeoutError:
            return _resource_timeout()
        except Exception:
            if time.monotonic() >= deadline:
                return _resource_timeout()
            continue
        if response.status == 429:
            rate_limit = rate_limit_details(response)
            return [
                rate_limited_case("remote auth metadata", "Protected resource rate limited discovery", rate_limit)
            ], {"metadataStatus": "rate-limited", "rateLimit": rate_limit}
        if time.monotonic() >= deadline:
            return _resource_timeout()
        if response.status != 200:
            continue
        document = _metadata_document(response)
        if document is None:
            if metadata_url is not None or "application/json" in _metadata_media_types(response):
                invalid_document = True
                break
            continue
        resource = document.get("resource")
        if not isinstance(resource, str) or resource != endpoint.geturl():
            return [
                VerificationCase(
                    "mcp",
                    "remote auth metadata",
                    False,
                    "Protected resource metadata does not identify this endpoint",
                    "authorization-metadata",
                )
            ], {"metadataStatus": "invalid"}
        authorization_servers = document.get("authorization_servers")
        if not isinstance(authorization_servers, list) or not authorization_servers:
            return [
                VerificationCase(
                    "mcp",
                    "remote auth metadata",
                    False,
                    "Protected resource metadata did not declare an authorization server",
                    "authorization-metadata",
                )
            ], {"metadataStatus": "invalid"}
        parsed_servers: list[tuple[str, ParseResult]] = []
        for raw_server in authorization_servers:
            server = https_metadata_url(raw_server, allow_query=False)
            if server is None:
                break
            parsed_servers.append((raw_server, server))
        if len(parsed_servers) != len(authorization_servers):
            return [
                VerificationCase(
                    "mcp",
                    "remote auth metadata",
                    False,
                    "Protected resource metadata declared an invalid HTTPS authorization server issuer",
                    "authorization-metadata",
                )
            ], {"metadataStatus": "invalid"}
        metadata_details: dict[str, object] = {
            "metadataStatus": "verified",
            "authorizationServerCount": len(parsed_servers),
            "authorizationServerSameOrigin": _same_remote_origin(endpoint, parsed_servers[0][1]),
        }
        try:
            bearer_methods = advertised_bearer_methods(document)
            scope_count = advertised_scope_count(document)
        except ValueError as exc:
            return [VerificationCase("mcp", "remote auth metadata", False, str(exc), "authorization-metadata")], {
                "metadataStatus": "invalid"
            }
        if bearer_methods is not None:
            metadata_details["bearerHeaderAdvertised"] = "header" in bearer_methods
            metadata_details["bearerBodyAdvertised"] = "body" in bearer_methods
            metadata_details["bearerQueryAdvertised"] = "query" in bearer_methods
            if "header" not in bearer_methods:
                metadata_details["metadataStatus"] = "invalid"
                return [
                    VerificationCase(
                        "mcp",
                        "remote auth metadata",
                        False,
                        "Protected resource metadata excludes the Authorization header bearer method",
                        "authorization-metadata",
                    )
                ], metadata_details
        if scope_count is not None:
            metadata_details["resourceScopeCount"] = scope_count
        if requested_scopes is not None:
            metadata_details["challengeScopeCount"] = len(requested_scopes)
            if scope_count is not None:
                advertised = cast("list[str]", document["scopes_supported"])
                metadata_details["unadvertisedScopeCount"] = len(requested_scopes.difference(advertised))
        authorization_server_identifier, authorization_server = parsed_servers[0]
        auth_cases, auth_details = _probe_authorization_server_metadata(
            endpoint,
            addresses,
            authorization_server,
            authorization_server_identifier,
            probe=probe,
            deadline=deadline,
        )
        metadata_details.update(auth_details)
        return [
            VerificationCase(
                "mcp",
                "remote auth metadata",
                True,
                "Protected resource metadata declared an HTTPS authorization server",
                "authorization-metadata",
            ),
            *auth_cases,
        ], metadata_details
    if invalid_document:
        return [
            VerificationCase(
                "mcp",
                "remote auth metadata",
                False,
                "Protected resource metadata was not a complete JSON document",
                "authorization-metadata",
            )
        ], {"metadataStatus": "invalid"}
    return [
        VerificationCase(
            "mcp",
            "remote auth metadata",
            True,
            "Protected resource metadata was unavailable; OAuth compatibility is unverified",
            "unverified-authorization-metadata",
        )
    ], {"metadataStatus": "missing"}


def _resource_timeout() -> tuple[list[VerificationCase], dict[str, object]]:
    return [
        VerificationCase("mcp", "remote auth metadata", False, "Protected resource metadata timed out", "transport")
    ], {"metadataStatus": "timeout"}
