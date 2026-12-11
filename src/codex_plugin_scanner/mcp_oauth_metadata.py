"""Validation for advertised OAuth metadata without contacting advertised endpoints."""

import json
import re
import time
from ipaddress import IPv6Address
from typing import NoReturn, Protocol, cast
from urllib.parse import ParseResult, urlparse

from .pinned_https import PinnedHTTPSResponse, rate_limit_details
from .verification_case import VerificationCase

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


# RFC 6749 section 3.3 defines the allowed characters in a single scope token.
_SCOPE_TOKEN = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]+")
_DNS_LABEL = re.compile(r"[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?", re.ASCII | re.IGNORECASE)


def _valid_metadata_host(host: str, netloc: str) -> bool:
    if netloc.startswith("["):
        if "%" in host or not re.fullmatch(r"\[[^\[\]]+\](?::[0-9]+)?", netloc):
            return False
        try:
            _ = IPv6Address(host)
        except ValueError:
            return False
        return True
    try:
        dns_name = host.encode("idna").decode("ascii").removesuffix(".")
    except UnicodeError:
        return False
    return len(dns_name) <= 253 and all(_DNS_LABEL.fullmatch(label) for label in dns_name.split("."))


def https_metadata_url(value: object, *, allow_query: bool = True) -> ParseResult | None:
    if (
        not isinstance(value, str)
        or not value
        or "#" in value
        or "\\" in value
        or (not allow_query and "?" in value)
        or any(character.isspace() or ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        return None
    try:
        parsed = urlparse(value)
        port = parsed.port
    except ValueError:
        return None
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.netloc.endswith(":")
        or port == 0
        or not _valid_metadata_host(parsed.hostname, parsed.netloc)
    ):
        return None
    return parsed


def advertised_scope_count(metadata: dict[str, object]) -> int | None:
    if "scopes_supported" not in metadata:
        return None
    scopes = metadata["scopes_supported"]
    if not isinstance(scopes, list) or any(
        not isinstance(scope, str) or not _SCOPE_TOKEN.fullmatch(scope) for scope in scopes
    ):
        raise ValueError("scopes_supported must be an array of OAuth scope tokens")
    return len(set(scopes))


def advertised_bearer_methods(metadata: dict[str, object]) -> frozenset[str] | None:
    if "bearer_methods_supported" not in metadata:
        return None
    methods = metadata["bearer_methods_supported"]
    if not isinstance(methods, list) or any(
        not isinstance(method, str) or method not in ("header", "body", "query") for method in methods
    ):
        raise ValueError("bearer_methods_supported must list recognized OAuth bearer methods")
    return frozenset(methods)


def _metadata_url_from_challenge(headers: tuple[tuple[str, str], ...]) -> str | None:
    for name, value in headers:
        if name != "www-authenticate":
            continue
        index = 0
        while index < len(value):
            while index < len(value) and value[index] in " ,\t":
                index += 1
            name_start = index
            while index < len(value) and value[index] not in "=,":
                index += 1
            parameter_name = value[name_start:index].strip().split()[-1].lower() if index > name_start else ""
            if index >= len(value) or value[index] != "=":
                while index < len(value) and value[index] != ",":
                    index += 1
                continue
            index += 1
            while index < len(value) and value[index] in " \t":
                index += 1
            if index < len(value) and value[index] == '"':
                index += 1
                characters: list[str] = []
                escaped = False
                while index < len(value):
                    character = value[index]
                    index += 1
                    if escaped:
                        characters.append(character)
                        escaped = False
                    elif character == "\\":
                        escaped = True
                    elif character == '"':
                        break
                    else:
                        characters.append(character)
                parameter_value = "".join(characters)
            else:
                value_start = index
                while index < len(value) and value[index] != ",":
                    index += 1
                parameter_value = value[value_start:index].strip().split()[0] if index > value_start else ""
            if parameter_name == "resource_metadata" and parameter_value:
                return parameter_value
    return None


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


def _metadata_document(response: PinnedHTTPSResponse) -> dict[str, object] | None:
    if response.body_truncated or not response.body_complete:
        return None
    if _metadata_media_types(response) != ["application/json"]:
        return None
    try:
        payload = json.loads(response.body.decode("utf-8"), parse_constant=_reject_non_json_constant)
    except ValueError:
        return None
    return payload if isinstance(payload, dict) else None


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
        if time.monotonic() >= deadline:
            break
        candidate = _same_origin_url(authorization_server, path)
        try:
            response = probe(
                candidate,
                auth_addresses,
                timeout_seconds=max(deadline - time.monotonic(), 0.001),
                max_body_bytes=MCP_REMOTE_METADATA_MAX_BODY_BYTES,
            )
        except Exception:
            continue
        if response.status == 429:
            return [
                VerificationCase(
                    "mcp",
                    "authorization server metadata",
                    False,
                    "Authorization server rate limited discovery",
                    "rate-limited",
                )
            ], {**details, "status": "rate-limited", "rateLimit": rate_limit_details(response)}
        if response.status != 200:
            continue
        document = _metadata_document(response)
        if document is None:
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
    metadata_url = _metadata_url_from_challenge(headers)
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
        if time.monotonic() >= deadline:
            break
        try:
            response = probe(
                candidate,
                addresses,
                timeout_seconds=max(deadline - time.monotonic(), 0.001),
                max_body_bytes=MCP_REMOTE_METADATA_MAX_BODY_BYTES,
            )
        except Exception:
            continue
        if response.status == 429:
            return [
                VerificationCase(
                    "mcp", "remote auth metadata", False, "Protected resource rate limited discovery", "rate-limited"
                )
            ], {"metadataStatus": "rate-limited", "rateLimit": rate_limit_details(response)}
        if response.status != 200:
            continue
        document = _metadata_document(response)
        if document is None:
            if metadata_url is not None or "application/json" in _metadata_media_types(response):
                invalid_document = True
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
