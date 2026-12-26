"""Field validation shared by OAuth metadata discovery checks."""

import re
from ipaddress import IPv6Address
from urllib.parse import ParseResult, urlparse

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
